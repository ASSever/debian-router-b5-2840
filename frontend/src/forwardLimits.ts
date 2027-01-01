import type { Draft } from "./FirewallRulesPanel";
import type { Translate } from "./locale";

// The agent reserves disabled ranges too. Count before expanding any range.
export function forwardLimits(rows: Draft["forwards"], t: Translate) {
  const owners = new Map<string, number>();
  for (const [index, row] of rows.entries()) {
    const number = index + 1;
    const end = row.wan_end || row.wan_port;
    if (!row.wan_port || end < row.wan_port) continue;
    if (row.lan_port + (end - row.wan_port) > 65535)
      return t("Forward {number} exceeds LAN port 65535.", { number });
    for (const protocol of row.protocol.split("+")) {
      if (owners.size + end - row.wan_port + 1 > 128)
        return t(
          "Forward {number} exceeds the limit of 128 port and protocol pairs.",
          { number },
        );
      for (let port = row.wan_port; port <= end; port++) {
        const key = protocol.toUpperCase() + " " + port;
        const earlier = owners.get(key);
        if (earlier)
          return t("{port} is reserved by forwards {earlier} and {number}.", {
            port: key,
            earlier,
            number,
          });
        owners.set(key, number);
      }
    }
  }
  return "";
}
