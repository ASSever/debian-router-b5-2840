import { useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import {
  matchesPort,
  portNetworks,
  type APPort,
  type RouterPlan,
} from "./apPlan";

function ComparePort({ port, filtered }: { port: APPort; filtered: boolean }) {
  const { t } = useLocale();
  const [mode, setMode] = useState("");
  const [pvid, setPvid] = useState("");
  const [tagged, setTagged] = useState("");
  const matches = matchesPort(port, mode, filtered ? pvid : "0", tagged);
  return (
    <fieldset className="static-wan-fields">
      <legend>{t("Compare the AP uplink locally")}</legend>
      <label className="static-wan-field">
        {t("Uplink mode")}
        <select value={mode} onChange={(e) => setMode(e.target.value)}>
          <option value="">—</option>
          <option value="access">Access</option>
          <option value="trunk">Trunk</option>
        </select>
      </label>
      {filtered && (
        <label className="static-wan-field">
          {t("Untagged VLAN ID (0 for tagged only)")}
          <input
            value={pvid}
            inputMode="numeric"
            maxLength={4}
            onChange={(e) => setPvid(e.target.value.trim())}
          />
        </label>
      )}
      <label className="static-wan-field">
        {t("Tagged VLAN IDs, separated by commas")}
        <input
          value={tagged}
          maxLength={64}
          onChange={(e) => setTagged(e.target.value)}
        />
      </label>
      {mode && (
        <p role="status">
          {t(
            matches
              ? "The entered values match the plan. Test each SSID with a client."
              : "Mismatch. Check access/trunk, PVID and the exact list of tags.",
          )}
        </p>
      )}
    </fieldset>
  );
}

export default function ExternalAP() {
  const { t } = useLocale();
  const api = useApi();
  const [plan, setPlan] = useState<RouterPlan>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [selected, select] = useState("");
  const ports = plan?.external_ap_ports ?? [];
  const port = ports.find((p) => p.name === selected);
  const filtered = !!plan?.config.bridge?.vlan;
  async function check() {
    setPlan(undefined);
    setFailed(false);
    setBusy(true);
    try {
      const r = await api("/api/network/lan", { timeoutMs: 10000 });
      if (!r.ok) throw new Error();
      const data: RouterPlan = await r.json();
      if (
        !data.config ||
        (data.external_ap_ports !== undefined &&
          !Array.isArray(data.external_ap_ports))
      )
        throw new Error();
      for (const p of data.external_ap_ports ?? []) {
        if (
          typeof p?.name !== "string" ||
          typeof p.ready !== "boolean" ||
          typeof p.forwarding !== "boolean" ||
          !Number.isInteger(p.pvid) ||
          (p.tagged != null &&
            (!Array.isArray(p.tagged) || !p.tagged.every(Number.isInteger)))
        )
          throw new Error();
        portNetworks(data, p);
      }
      const first = data.external_ap_ports?.[0]?.name ?? "";
      select(
        data.external_ap_ports?.some((p) => p.name === selected)
          ? selected
          : first,
      );
      setPlan(data);
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <details className="lan-ap" data-external-ap="">
      <summary>
        {t("External access point")} · {t("Local comparison")}
      </summary>
      <p className="lan-safety">
        {t(
          "Compare the saved port with the AP. This check sends no settings to either device.",
        )}
      </p>
      <details className="lan-ap-help">
        <summary>{t("How to connect the access point")}</summary>
        <p>
          {t(
            "Use AP or bridge mode. Disable NAT and the AP DHCP server to prevent double NAT and competing leases.",
          )}
        </p>
        <p>
          {t(
            "Use one uplink to avoid a loop. A trunk requires 802.1Q support on the AP and every switch. Map each SSID to its VLAN.",
          )}
        </p>
        <p>
          {t(
            "Only the saved router profile is checked. The external AP is neither configured nor detected. Refresh after changes.",
          )}
        </p>
      </details>
      <button
        type="button"
        className="refresh-button"
        disabled={busy}
        onClick={() => void check()}
      >
        {t("Check router ports")}
      </button>
      {busy && <p role="status">{t("Loading…")}</p>}
      {failed && <p role="alert">{t("LAN status is unavailable.")}</p>}
      {plan && !port && (
        <p role="status">
          {t(
            "No confirmed port plan. Check the managed LAN profile and bridge membership.",
          )}
        </p>
      )}
      {plan && port && (
        <>
          <label className="static-wan-field">
            {t("Router port")}
            <select value={selected} onChange={(e) => select(e.target.value)}>
              {ports.map((p) => (
                <option key={p.name}>{p.name}</option>
              ))}
            </select>
          </label>
          <p role="status">
            {t(
              port.ready
                ? "Router side ready for DHCP and DNS"
                : !port.forwarding
                  ? "No carrier or bridge forwarding"
                  : "Check LAN confirmation, DHCP, DNS and VLAN readiness.",
            )}
          </p>
          <p>
            {port.tagged?.length ? "Trunk" : "Access"} · PVID{" "}
            {filtered ? port.pvid || t("Tagged only") : "—"} · {t("Tagged")}{" "}
            {(port.tagged ?? []).join(", ") || "—"}
          </p>
          {!filtered && (
            <p>
              {t(
                "Unfiltered LAN. Do not rely on this port to isolate tagged clients.",
              )}
            </p>
          )}
          {portNetworks(plan, port).map((n) => (
            <div className="lan-ap-network" key={n.zone}>
              <strong>
                {n.role
                  ? t(n.role === "guest" ? "Guest VLAN" : "IoT VLAN")
                  : "LAN"}{" "}
                {n.vid ?? ""} · {t(n.tagged ? "Tagged" : "Untagged")} · {n.zone}
              </strong>
              <p>
                {n.address} · {t("Gateway")} {n.gateway}
              </p>
              <p>
                {n.pool
                  ? "DHCP " + n.pool + " · DNS " + n.dns
                  : t("DHCP disabled")}
              </p>
            </div>
          ))}
          <ComparePort key={port.name} port={port} filtered={filtered} />
        </>
      )}
    </details>
  );
}
