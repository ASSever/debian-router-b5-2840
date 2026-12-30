import { createContext } from "react";
import type { Device } from "./DeviceRegistryPanel";

// The router state carries only a lookup key. Never copy a saved IP to an editor.
export const DeviceOriginContext = createContext<Device | undefined>(undefined);

export function confirmedAddresses(d: Device) {
  return d.addresses
    .filter(
      (a) =>
        a.confidence !== "conflict" &&
        (a.leased || a.confidence === "observed"),
    )
    .map((a) => a.ip);
}
