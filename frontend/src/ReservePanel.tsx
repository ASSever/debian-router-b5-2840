import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { different, useUnsaved } from "./drafts";
import { visibleInterval } from "./visibleInterval";
import { reserveNow, reserveScope, validReserve } from "./reserveView";
import "./reservePanel.css";

type Settings = {
  first: number;
  up: number;
  down: number;
  pause: number;
  return: string;
};
export type Transition = {
  seq: number;
  at_ms: number;
  from: string;
  to: string;
  reason: string;
};
export type State = {
  revision: string;
  group: string;
  sources: string[];
  order: number[];
  live: number[];
  settings: Settings;
  now_ms: number;
  applied: number;
  manual: number;
  until_ms: number;
  pause_until_ms: number;
  probed_ms: number;
  outcomes: Record<number, string[]> | null;
  decision: { status: string; fresh_until_ms?: number };
  history: Transition[];
  change: string;
  changed_ms: number;
  preview?: Transition[];
  receipt?: string;
  expires?: number;
  started: number;
};
type Request = {
  action: "read" | "review" | "save" | "pin" | "auto";
  revision?: string;
  settings?: Settings;
  member?: number;
  seconds?: number;
  confirm?: boolean;
  receipt?: string;
  expires?: number;
};
const reasons: Record<string, string> = {
  confirmed: "First confirmed server",
  failed_over: "Previous server failed",
  preferred_recovered: "Preferred server recovered",
  no_confirmed_path: "No confirmed exit",
  expired: "Probe expired",
  awaiting_probes: "Awaiting fresh checks",
  stopped: "Server removed or stopped",
  connect: "Connection failed",
  local: "Local probe failure",
  certificate: "Certificate rejected",
  handshake: "Handshake failed",
  send: "Send failed",
  no_reply: "No reply",
  bad_reply: "Invalid reply",
  wrong_exit: "Wrong exit",
  refused: "Target refused",
  ok: "Confirmed",
};
const offline = "No isolated group is available. The current exit is unknown.";
const conflict = "Group changed. Reload before editing.";
const invalid = "Check thresholds and the available servers.";
const time = (ms: number) => (ms / 1000).toFixed(3);
const remaining = (ms: number) => Math.max(0, Math.ceil(ms / 1000));

function Transitions({ rows }: { rows: Transition[] }) {
  const { t } = useLocale();
  const name = (key: string) => (key === "block" ? t("Blocked") : key);
  if (!rows.length) return <p>{t("No transitions yet")}</p>;
  return (
    <>
      <small>{t("From session start, seconds")}</small>
      <ol>
        {rows.map((v) => (
          <li key={v.seq} data-event={v.reason} data-at={v.at_ms}>
            {time(v.at_ms)} · {name(v.from)} → {name(v.to)} ·{" "}
            {t(reasons[v.reason] ?? "Check failed")}
          </li>
        ))}
      </ol>
    </>
  );
}
function Status({ state: s, now }: { state: State; now: number }) {
  const { t } = useLocale();
  const expired = !!s.probed_ms && now >= s.probed_ms + 15000;
  const timedOut = !!s.manual && now >= s.until_ms;
  const old = now - s.now_ms > 5000 || document.hidden;
  const shown =
    old ||
    expired ||
    timedOut ||
    !s.live.includes(s.applied) ||
    now >= (s.decision.fresh_until_ms ?? 0)
      ? 0
      : s.applied;
  const reason = old
    ? "Polling paused. Refresh to see the current exit."
    : expired
      ? "Observation expired"
      : !s.probed_ms || timedOut
        ? "Awaiting fresh checks"
        : "No eligible server. New connections are blocked.";
  const current = shown ? "s" + shown : t(reason);
  return (
    <>
      <div
        className="reserve-status"
        tabIndex={-1}
        data-current={shown}
        data-manual={s.manual}
        data-change={s.change}
      >
        <div>
          <h4>
            {t("Current exit")} · {s.group}
          </h4>
          <strong role="status">{current}</strong>
          <p>
            {s.manual ? (
              <>
                s{s.manual} ·{" "}
                {t("Pinned until {end} s from start · {n} s left", {
                  end: time(s.until_ms),
                  n: remaining(s.until_ms - now),
                })}
              </>
            ) : (
              t("Automatic selection")
            )}
          </p>
          {s.change && (
            <p>
              {time(s.changed_ms)} ·{" "}
              {t(
                s.change === "expired"
                  ? "Pin ended. Checking again."
                  : s.change === "auto"
                    ? "Automatic selection resumed"
                    : s.change === "save"
                      ? "Policy saved for this session"
                      : "Temporary selection",
              )}
            </p>
          )}
          {shown > 0 && s.pause_until_ms > now && (
            <p data-pause={remaining(s.pause_until_ms - now)}>
              {t("Pause before preferred return · {n} s", {
                n: remaining(s.pause_until_ms - now),
              })}
            </p>
          )}
        </div>
        <div>
          <h4>{t("Latest transition")}</h4>
          <Transitions rows={s.history.slice(-1)} />
          <details>
            <summary>{t("Session history")}</summary>
            <Transitions rows={s.history.slice().reverse()} />
          </details>
        </div>
      </div>
      <p>
        {t("Sources for this group")} ·{" "}
        {s.sources.map((id) => id || t("Any source")).join(", ") || "—"}
      </p>
      <p>
        {t(
          "Only new connections use the selected server. Reconnect existing TCP sessions to change their exit.",
        )}
      </p>
      <h4>{t("Server probes")}</h4>
      <small>
        {s.probed_ms
          ? t("Last probe at {time} s from start", { time: time(s.probed_ms) })
          : t("Awaiting fresh checks")}
      </small>
      <div className="reserve-probes">
        {s.order.map((id) => (
          <div key={id} data-server={id}>
            <strong>s{id}</strong>
            {!s.live.includes(id) ? (
              <p data-removed>{t("Server removed or stopped")}</p>
            ) : old || timedOut || expired || !s.outcomes?.[id] ? (
              <p>{t(expired ? "Observation expired" : "Pending check")}</p>
            ) : (
              <ul>
                {s.outcomes[id].map((v, i) => (
                  <li data-result={v} key={i}>
                    {["TCP4", "TCP6", "UDP4", "UDP6"][i]} ·{" "}
                    {t(reasons[v] ?? "Check failed")}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </>
  );
}
function NumberInput({
  label,
  name,
  value,
  min,
  max,
  edit,
}: {
  label: string;
  name: string;
  value: number;
  min: number;
  max: number;
  edit: (n: number) => void;
}) {
  const { t } = useLocale();
  return (
    <label>
      {t(label)} ({min}–{max})
      <input
        type="number"
        step={1}
        required
        name={name}
        min={min}
        max={max}
        value={value || ""}
        onChange={(e) => edit(Number(e.target.value))}
      />
    </label>
  );
}
type EditorProps = {
  state: State;
  now: number;
  busy: boolean;
  send: (q: Request) => void;
  review?: State;
  clear: () => void;
};
function Policy({
  state: s,
  now,
  busy,
  send,
  review,
  clear,
  editing,
}: EditorProps & { editing: (value: boolean) => void }) {
  const { t } = useLocale();
  const [draft, setDraft] = useState(s.settings);
  const [confirm, agree] = useState(false);
  const dirty = different(draft, s.settings);
  useUnsaved(dirty);
  function edit(patch: Partial<Settings>) {
    const next = { ...draft, ...patch };
    editing(different(next, s.settings));
    setDraft(next);
    agree(false);
    clear();
  }
  const valid =
    Number.isInteger(draft.down) &&
    draft.down >= 1 &&
    draft.down <= 4 &&
    Number.isInteger(draft.up) &&
    draft.up >= 1 &&
    draft.up <= 5 &&
    Number.isInteger(draft.pause) &&
    draft.pause >= 1 &&
    draft.pause <= 120;
  const blocked = busy || !!s.manual || s.live.length !== 2;
  const order = (x: number) =>
    "s" + x + " → s" + s.order.find((id) => x !== id);
  const expires = review?.expires ?? 0;
  return (
    <fieldset disabled={blocked}>
      <legend>{t("Failover policy")}</legend>
      <div className="reserve-fields">
        <label>
          {t("Priority order")}
          <select
            name="first"
            value={draft.first}
            onChange={(e) => edit({ first: Number(e.target.value) })}
          >
            {s.order.map((id) => (
              <option key={id} value={id} disabled={!s.live.includes(id)}>
                {order(id)}
              </option>
            ))}
          </select>
        </label>
        <NumberInput
          name="down"
          label="Failures before switching"
          value={draft.down}
          min={1}
          max={4}
          edit={(down) => edit({ down })}
        />
        <NumberInput
          name="up"
          label="Successes before admission"
          value={draft.up}
          min={1}
          max={5}
          edit={(up) => edit({ up })}
        />
        <NumberInput
          name="pause"
          label="Return delay in seconds"
          value={draft.pause}
          min={1}
          max={120}
          edit={(pause) => edit({ pause })}
        />
        <label>
          {t("Return rule")}
          <select
            name="return"
            value={draft.return}
            onChange={(e) => edit({ return: e.target.value })}
          >
            <option value="prefer">{t("Prefer the first server")}</option>
            <option value="sticky">{t("Keep a working backup")}</option>
          </select>
        </label>
      </div>
      <div className="static-wan-actions">
        <button
          className="refresh-button"
          type="button"
          data-preview
          disabled={!valid}
          onClick={() => {
            agree(false);
            send({ action: "review", revision: s.revision, settings: draft });
          }}
        >
          {t("Preview failure")}
        </button>
        {dirty && (
          <button
            className="refresh-button"
            data-discard
            type="button"
            onClick={() => edit(s.settings)}
          >
            {t("Discard policy edits")}
          </button>
        )}
      </div>
      {review?.preview && (
        <div className="reserve-preview" tabIndex={-1}>
          <div className="reserve-plan">
            <strong>{order(draft.first)}</strong>
            <span>
              {t("Affected sources")} ·{" "}
              {s.sources.map((id) => id || t("Any source")).join(", ") || "—"}
            </span>
            {now < expires && (
              <span>
                {t("Review valid for {count} s", {
                  count: remaining(expires - now),
                })}
              </span>
            )}
          </div>
          <h4>{t("Example · loss, recovery, loss of both")}</h4>
          <Transitions rows={review.preview} />
          <p>
            {t("If both fail, traffic is blocked. Direct access is forbidden.")}
          </p>
          {now >= expires ? (
            <p role="alert">{t("Preview expired. Run it again.")}</p>
          ) : (
            <>
              <label className="reserve-check">
                <input
                  type="checkbox"
                  data-consent
                  checked={confirm}
                  onChange={(e) => agree(e.target.checked)}
                />
                {t("Apply to all listed sources")}
              </label>
              <button
                className="refresh-button"
                type="button"
                data-save
                disabled={!confirm || !valid || !review.receipt}
                onClick={() => {
                  if (
                    document.hidden ||
                    !confirm ||
                    !valid ||
                    reserveNow(review) >= expires ||
                    reserveScope(review) !== reserveScope(s)
                  )
                    return;
                  send({
                    action: "save",
                    revision: s.revision,
                    settings: draft,
                    confirm: true,
                    receipt: review.receipt,
                    expires,
                  });
                }}
              >
                {t("Save session policy")}
              </button>
            </>
          )}
        </div>
      )}
    </fieldset>
  );
}
function Manual({ state: s, busy, send }: EditorProps) {
  const { t } = useLocale();
  const [member, choose] = useState(s.live[0] ?? 0);
  const [seconds, setSeconds] = useState(60);
  const [confirm, agree] = useState(false);
  const canPin =
    confirm &&
    s.live.includes(member) &&
    Number.isInteger(seconds) &&
    seconds >= 15 &&
    seconds <= 600;
  return (
    <fieldset disabled={busy}>
      <legend>{t("Temporary selection")}</legend>
      <p>
        {t(
          "If the pinned server fails, new connections are blocked. When the pin ends, automatic selection starts with fresh probes.",
        )}
      </p>
      <p>
        {t("Return rule")} ·{" "}
        {t(
          s.settings.return === "prefer"
            ? "Prefer the first server"
            : "Keep a working backup",
        )}{" "}
        · {s.settings.pause} {t("s")}
      </p>
      {s.manual ? (
        <button
          type="button"
          className="refresh-button"
          data-release
          onClick={() =>
            send({ action: "auto", revision: s.revision, confirm: true })
          }
        >
          {t("Release and check again")}
        </button>
      ) : (
        <>
          <div className="reserve-fields">
            <label>
              {t("Choose an allowed server")}
              <select
                name="pin"
                value={member}
                onChange={(e) => {
                  choose(Number(e.target.value));
                  agree(false);
                }}
              >
                {s.live.map((id) => (
                  <option key={id} value={id}>
                    s{id}
                  </option>
                ))}
              </select>
            </label>
            <NumberInput
              name="seconds"
              label="Duration in seconds"
              min={15}
              max={600}
              value={seconds}
              edit={(n) => {
                setSeconds(n);
                agree(false);
              }}
            />
          </div>
          <label className="reserve-check">
            <input
              type="checkbox"
              data-pin-confirm
              checked={confirm}
              onChange={(e) => agree(e.target.checked)}
            />
            {t("Confirm temporary selection")}
          </label>
          <button
            type="button"
            className="refresh-button"
            data-pin
            disabled={!canPin}
            onClick={() =>
              send({
                action: "pin",
                revision: s.revision,
                member,
                seconds,
                confirm: true,
              })
            }
          >
            {t("Pin server")}
          </button>
        </>
      )}
    </fieldset>
  );
}

export default function ReservePanel() {
  const api = useApi();
  const { t } = useLocale();
  const [state, setState] = useState<State>();
  const [review, setReview] = useState<State>();
  const [watch, observe] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const changed = useRef(false);
  const editing = useCallback((value: boolean) => {
    changed.current = value;
    setDirty(value);
  }, []);
  const [clock, tick] = useState(() => performance.now());
  const controller = useRef<AbortController | null>(null);
  const box = useRef<HTMLElement>(null);
  const latest = useRef<State | undefined>(undefined);
  const scope = state ? reserveScope(state) : undefined;
  const writing = useRef(false);
  const focusAfter = useRef("");
  // Wait for React to mount the result. A frame can run before the commit.
  useLayoutEffect(() => {
    if (busy || !focusAfter.current) return;
    const target = focusAfter.current;
    focusAfter.current = "";
    if (!document.hidden)
      box.current?.querySelector<HTMLElement>(target)?.focus();
  });
  const send = useCallback(
    async (q: Request, poll = false) => {
      if (document.hidden || writing.current || (poll && controller.current))
        return;
      const current = latest.current;
      if (
        q.action !== "read" &&
        (!current ||
          q.revision !== current.revision ||
          reserveNow(current) - current.now_ms > 5000)
      )
        return;
      writing.current = q.action !== "read";
      controller.current?.abort();
      const c = new AbortController();
      controller.current = c;
      if (!poll) setBusy(true);
      const started = performance.now();
      try {
        const r = await api("/api/network/path/reserve", {
          signal: c.signal,
          method: q.confirm ? "PUT" : "POST",
          timeoutMs: 4500,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(q.action === "read" ? { action: "read" } : q),
        });
        if (!r.ok)
          throw new Error(
            r.status === 409 ? conflict : r.status === 400 ? invalid : offline,
          );
        const result: State = await r.json();
        if (c.signal.aborted) return;
        if (!validReserve(result)) throw new Error(offline);
        const same = scope === reserveScope(result);
        if (
          q.action === "review" &&
          (!same ||
            !result.preview?.length ||
            !result.receipt ||
            !/^[a-f0-9]{64}$/.test(result.receipt) ||
            !Number.isSafeInteger(result.expires) ||
            (result.expires ?? 0) <= result.now_ms ||
            (result.expires ?? 0) > result.now_ms + 60000)
        )
          throw new Error(conflict);
        if (poll && changed.current && result.revision !== q.revision)
          throw new Error(conflict);
        if (poll && !same) setReview(undefined);
        if (
          q.confirm &&
          (result.revision === q.revision ||
            (q.action === "save" && different(result.settings, q.settings)) ||
            (q.action === "pin" &&
              (result.manual !== q.member ||
                result.until_ms <= result.now_ms)) ||
            (q.action === "auto" && result.manual !== 0))
        )
          throw new Error(conflict);
        const next = { ...result, started };
        tick(performance.now());
        setError("");
        latest.current = next;
        setState(next);
        observe(true);
        if (!poll) {
          if (
            q.action !== "review" &&
            (q.action !== "read" || result.revision !== q.revision)
          )
            editing(false);
          setReview(q.action === "review" ? next : undefined);
          focusAfter.current =
            q.action === "review" ? ".reserve-preview" : ".reserve-status";
        }
      } catch (e) {
        if (c.signal.aborted) return;
        latest.current = undefined;
        const message = e instanceof Error ? e.message : "";
        setReview(undefined);
        setError(
          message === conflict || message === invalid ? message : offline,
        );
        observe(false);
        if (!poll) focusAfter.current = '[role="alert"]';
      } finally {
        if (!c.signal.aborted) {
          writing.current = false;
          controller.current = null;
          setBusy(false);
        }
      }
    },
    [api, editing, scope],
  );
  const revision = state?.revision;
  useEffect(() => {
    if (!watch) return;
    const read = () => {
      if (!document.hidden) void send({ action: "read", revision }, true);
    };
    const stop = visibleInterval(read, 1500);
    const update = () => tick(performance.now());
    const stopClock = visibleInterval(update, 500);
    function visibility() {
      update();
      read();
    }
    document.addEventListener("visibilitychange", visibility);
    return () => {
      stop();
      stopClock();
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [watch, send, revision]);
  useEffect(() => () => controller.current?.abort(), []);
  const now = state ? reserveNow(state, clock) : 0;
  const stale = !watch || !state || now - state.now_ms > 5000;
  return (
    <section
      id="reserve-panel"
      className="static-wan-form reserve-panel"
      ref={box}
      aria-label={t("Server failover")}
    >
      <h3>{t("Server failover")}</h3>
      {watch && state && (
        <div className="reserve-summary">
          <span>
            {t("Priority order")}{" "}
            <strong>{state.order.map((id) => "s" + id).join(" → ")}</strong>
          </span>
          <span>
            {t("Available servers")}{" "}
            <strong>
              {state.live.length}/{state.order.length}
            </strong>
          </span>
          <span>
            {t("Session history")} <strong>{state.history.length}</strong>
          </span>
        </div>
      )}
      <p>
        {t(
          "Watch this group only while the panel is open. Session settings are temporary.",
        )}
      </p>
      {error && (
        <p role="alert" tabIndex={-1}>
          {t(error)}
        </p>
      )}
      {!watch ? (
        <button
          type="button"
          className="refresh-button"
          data-read
          disabled={busy}
          onClick={() => {
            if (dirty) {
              editing(false);
              setState(undefined);
            }
            void send({ action: "read", revision });
          }}
        >
          {t(
            busy
              ? "Loading group…"
              : dirty
                ? "Discard policy edits"
                : error
                  ? "Read group again"
                  : "Read the isolated group",
          )}
        </button>
      ) : (
        <button
          type="button"
          className="refresh-button"
          disabled={busy || dirty}
          data-stop
          onClick={() => {
            controller.current?.abort();
            controller.current = null;
            observe(false);
            latest.current = undefined;
            setState(undefined);
            setReview(undefined);
          }}
        >
          {t("Stop watching")}
        </button>
      )}
      {state && watch && <Status state={state} now={now} />}
      {state && (
        <div key={state.revision} className="reserve-controls">
          <Policy
            state={state}
            now={now}
            busy={busy || stale}
            send={send}
            review={
              review && reserveScope(review) === scope ? review : undefined
            }
            clear={() => setReview(undefined)}
            editing={editing}
          />
          <Manual
            key={scope}
            state={state}
            now={now}
            busy={busy || stale || dirty}
            send={send}
            clear={() => setReview(undefined)}
          />
        </div>
      )}
    </section>
  );
}
