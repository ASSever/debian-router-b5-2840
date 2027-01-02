import { createContext, useContext } from "react";
import { jsonBody, type ApiRequest } from "./api";
import type { Format } from "./configurationFile";

export const trustedPanel = "https://router.home.arpa:8443/";
const idPattern = /^[0-9a-f]{32}$/;
const storageKey = "b5.configuration.operation";
export function remembered(): string | undefined {
  try {
    const id = sessionStorage.getItem(storageKey);
    if (id && idPattern.test(id)) return id;
  } catch {
    /* The router still exposes its latest operation after sign-in. */
  }
}
export function remember(id?: string) {
  try {
    if (id && idPattern.test(id)) sessionStorage.setItem(storageKey, id);
    else sessionStorage.removeItem(storageKey);
  } catch {
    /* Storage is optional. */
  }
}

export const phaseText = {
  preparing: "Preparing the settings…",
  prepared: "Ready to start the change.",
  arming: "Setting up automatic rollback…",
  applying: "Applying the settings…",
  waiting: "Check the router before confirming.",
  reverting: "Restoring the previous settings…",
  finalizing: "Checking the final state…",
  confirmed: "The router confirmed the file settings.",
  "rolled-back": "The router restored the previous settings.",
  cancelled: "The operation was cancelled before applying the settings.",
} as const;
export type Operation = {
  id: string;
  stage: keyof typeof phaseText;
  revision: string;
  gateway?: string;
  previous_gateway?: string;
  reason?: string;
  server_time: string;
  deadline?: string;
  verified: boolean;
  proof?: string;
};
export function finished(op: Operation) {
  return ["confirmed", "rolled-back", "cancelled"].includes(op.stage);
}
function gateway(value: unknown) {
  return (
    typeof value === "string" &&
    value.split(".").length === 4 &&
    value
      .split(".")
      .every((part) => /^(0|[1-9]\d?\d?)$/.test(part) && Number(part) <= 255)
  );
}
function operation(value: Operation & { panel?: string }): Operation {
  if (
    !value ||
    !Object.hasOwn(phaseText, value.stage) ||
    typeof value.id !== "string" ||
    !idPattern.test(value.id) ||
    typeof value.revision !== "string" ||
    !/^\d{1,20}$/.test(value.revision) ||
    value.panel !== trustedPanel ||
    !Number.isFinite(Date.parse(value.server_time)) ||
    typeof value.verified !== "boolean" ||
    (value.proof !== undefined &&
      (typeof value.proof !== "string" ||
        !/^[0-9a-f]{64}$/.test(value.proof))) ||
    (value.stage === "waiting" &&
      (!gateway(value.gateway) ||
        !gateway(value.previous_gateway) ||
        !Number.isFinite(Date.parse(value.deadline ?? "")) ||
        Date.parse(value.deadline!) - Date.parse(value.server_time) > 120001))
  )
    throw Error("Invalid operation");
  return value;
}
export async function readOperation(
  api: ApiRequest,
  signal: AbortSignal,
  id?: string,
): Promise<Operation | null> {
  const res = await api("/api/config/operation", {
    headers: id ? { "X-Router-Operation": id } : undefined,
    signal,
    timeoutMs: 15000,
  });
  if (!res.ok) throw Error("Status unavailable");
  const data = await res.json();
  if (
    !id &&
    data?.stage === "idle" &&
    !data.id &&
    data.panel === trustedPanel &&
    data.verified === false &&
    Number.isFinite(Date.parse(data.server_time))
  )
    return null;
  const op = operation(data);
  if (id && op.id !== id) throw Error("Different operation");
  return op;
}

export type Write =
  | {
      action: "apply";
      file: File;
      format: Format;
      receipt: string;
      expires: number;
    }
  | { action: "confirm" | "cancel"; operation: Operation };

export async function writeOperation(
  api: ApiRequest,
  input: Write,
  password: string,
  valid: () => boolean,
) {
  const fields = { password, confirm: true };
  const body =
    input.action === "apply"
      ? {
          ...fields,
          format: input.format,
          document: new TextDecoder("utf-8", { fatal: true }).decode(
            await input.file.arrayBuffer(),
          ),
        }
      : input.action === "confirm"
        ? {
            ...fields,
            id: input.operation.id,
            client_verified: true,
            proof: input.operation.proof,
          }
        : { ...fields, id: input.operation.id };
  if (
    !valid() ||
    document.hidden ||
    (input.action === "apply" && performance.now() >= input.expires)
  )
    return { error: "The check expired. Review the current settings again." };
  const json = jsonBody(body);
  const headers = new Headers(json.headers);
  if (input.action === "apply")
    headers.set("If-Match", JSON.stringify(input.receipt));
  const response = await api("/api/config/" + input.action, {
    ...json,
    method: "POST",
    headers,
    timeoutMs: 55000,
  });
  if (response.ok) {
    const op = operation(await response.json());
    if (input.action !== "apply" && op.id !== input.operation.id)
      throw Error("Different operation");
    return { id: op.id };
  }
  switch (response.status) {
    case 403:
    case 401:
      return { error: "Check the administrator password and sign in again." };
    case 409:
      return {
        error:
          "Check the latest operation and your LAN connection before trying again.",
      };
    case 412:
    case 428:
      return { error: "The check expired. Review the current settings again." };
    case 422:
    case 400:
      return {
        error:
          "This change cannot be applied. Check the file and the management connection.",
      };
    case 429:
      return { error: "Too many attempts. Wait and try again." };
    default:
      throw Error("Unknown result");
  }
}
export const OperationContext = createContext<{
  identity?: string;
  summary?: { stage: Operation["stage"]; current: boolean; seconds: number };
  active: boolean;
  ready: boolean;
  busy: boolean;
  submit: (write: Write, password: string) => boolean;
  refresh: () => void;
} | null>(null);
export const useOperation = () => useContext(OperationContext);
