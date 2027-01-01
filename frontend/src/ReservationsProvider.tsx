import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useApi } from "./auth";
import {
  changeReservation,
  loadReservations,
  lookup,
  ReservationContext,
  ReservationError,
  reservationProblem,
  type Change,
  type Feedback,
  type ReservationList,
} from "./dhcpReservations";
import { useNetworkTransaction } from "./networkTransaction";

import {
  matchesFinal,
  sendBatch,
  type BatchResult,
  type Operation,
} from "./reservationBatch";

type Verification = { zone: string; change: Change };
const changed = "The reservation changed. Refresh and review it before saving.";
const uncertain =
  "The router accepted the change, but the list could not be verified. Refresh reservations before editing.";
const unknown =
  "The result is unknown. Refresh reservations before trying again.";

function verify(
  list: ReservationList,
  { zone, change }: Verification,
): Feedback {
  const { previous, desired, device } = change;
  const current = desired && lookup(list, desired.mac);
  const old = previous && lookup(list, previous.mac);
  if (
    !list.managed ||
    list.zone !== zone ||
    current?.address !== desired?.address ||
    (old && old !== current)
  ) {
    return { message: changed, error: true };
  }
  return {
    message: desired ? "Reservation saved." : "Reservation removed.",
    error: false,
    device: device?.zone ? (desired ?? previous)?.mac : undefined,
  };
}

export default function ReservationsProvider({
  children,
  active = true,
}: {
  children: ReactNode;
  active?: boolean;
}) {
  const api = useApi();
  const [list, setList] = useState<ReservationList>();
  const [feedback, setFeedback] = useState<Feedback>();
  const [phase, setPhase] = useState<"reading" | "writing" | "stale" | "ready">(
    "reading",
  );
  const request = useRef<AbortController | null>(null);
  const writing = useRef(false);
  const verification = useRef<Verification | null>(null);
  const { clock } = useNetworkTransaction();
  const operation = clock?.transaction;
  const roleChange =
    operation?.kind === "roles" ? operation.id + "/" + operation.stage : "";
  const [readRole, setReadRole] = useState<string>();
  const latestRole = useRef(roleChange);
  const [wasActive, setWasActive] = useState(active);
  if (wasActive !== active) {
    setWasActive(active);
    if (phase === "ready") setPhase("reading");
  }
  const reading =
    phase === "reading" || (phase !== "stale" && readRole !== roleChange);

  // Each read supersedes its predecessor, including the first one. A manual
  // retry after a successful write still has to verify that exact change.
  const read = useCallback(
    (conflict?: Feedback) => {
      if (writing.current) return;
      request.current?.abort();
      const controller = new AbortController();
      request.current = controller;
      const role = latestRole.current;
      return loadReservations(api, controller.signal)
        .catch(() => null)
        .then((actual) => {
          if (controller.signal.aborted) return;
          setReadRole(role);
          if (actual) {
            const pending = verification.current;
            const result = pending ? verify(actual, pending) : conflict;
            setList(actual);
            setFeedback(result);
            verification.current = null;
            setPhase(pending && result?.error ? "stale" : "ready");
            return actual;
          } else {
            setPhase("stale");
            setFeedback({
              error: true,
              message: verification.current
                ? uncertain
                : conflict
                  ? "The list may have changed. Refresh reservations before editing."
                  : "Could not load DHCP reservations.",
            });
          }
        });
    },
    [api],
  );

  const refresh = useCallback(
    (conflict?: Feedback) => {
      if (writing.current) return;
      setPhase("reading");
      setFeedback(undefined);
      return read(conflict);
    },
    [read],
  );

  // Only a session boundary cancels a write. A role transition may arrive
  // after the server has committed but before the browser sees its reply.
  useEffect(
    () => () => {
      request.current?.abort();
      writing.current = false;
    },
    [api],
  );

  useEffect(() => {
    latestRole.current = roleChange;
    if (!active) return;
    void read();
    const onFocus = () => {
      void refresh();
    };
    window.addEventListener("focus", onFocus);
    return () => {
      window.removeEventListener("focus", onFocus);
      if (!writing.current && !verification.current) request.current?.abort();
    };
  }, [read, refresh, roleChange, active]);

  async function change(input: Change) {
    const { previous, desired, device } = input;
    if (
      !active ||
      writing.current ||
      reading ||
      phase !== "ready" ||
      !list?.managed ||
      (!previous && !desired) ||
      (device && device.zone !== list.zone)
    )
      return false;
    const problem = reservationProblem(list, input);
    if (problem) {
      setFeedback({ message: problem, error: true });
      return false;
    }
    if (previous && lookup(list, previous.mac)?.address !== previous.address) {
      await refresh({ error: true, message: changed });
      return false;
    }
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    writing.current = true;
    setPhase("writing");
    setFeedback(undefined);
    try {
      await changeReservation(api, list.zone, input, controller.signal);
    } catch (error) {
      if (controller.signal.aborted) return false;
      writing.current = false;
      if (
        error instanceof ReservationError &&
        error.status >= 400 &&
        error.status < 500
      ) {
        const failure = { message: error.message, error: true };
        if (
          error.status === 409 ||
          error.status === 404 ||
          roleChange !== latestRole.current
        )
          await refresh(failure);
        else {
          setFeedback(failure);
          setPhase("ready");
        }
      } else {
        setFeedback({ message: unknown, error: true });
        setPhase("stale");
      }
      return false;
    }
    if (controller.signal.aborted) return false;
    writing.current = false;
    verification.current = { zone: list.zone, change: input };
    void refresh();
    return true;
  }

  async function batchChange(
    op: Operation,
    readOnly: boolean,
  ): Promise<BatchResult> {
    if (
      !active ||
      writing.current ||
      reading ||
      (!readOnly &&
        (phase !== "ready" || !list?.managed || op.review.zone !== list.zone))
    )
      return readOnly ? "uncertain" : "changed";
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    writing.current = true;
    setPhase("writing");
    setFeedback(undefined);
    const result = await sendBatch(api, op, controller.signal, readOnly).catch(
      () => "uncertain" as const,
    );
    if (controller.signal.aborted) return "uncertain";
    writing.current = false;
    const actual = await refresh();
    if (result === "verified" && (!actual || !matchesFinal(actual, op.review)))
      return actual ? "changed" : "uncertain";
    return result;
  }

  return (
    <ReservationContext.Provider
      value={{
        list,
        busy: reading || phase === "writing",
        writing: phase === "writing",
        stale: phase === "stale",
        feedback: reading ? undefined : feedback,
        refresh: () => void refresh(),
        change,
        batchChange,
      }}
    >
      {children}
    </ReservationContext.Provider>
  );
}
