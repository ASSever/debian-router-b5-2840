import OperationStrip from "./OperationStrip";
import { InspectorHost } from "./inspectorHost";
import { createPortal, flushSync } from "react-dom";
import OpenSections from "./OpenSections";
import { visibleInterval } from "./visibleInterval";
import {
  CompactInspector,
  MenuControl,
  SectionInspector,
  SectionMenu,
  SectionSearch,
} from "./Workbench";
import DeviceOrigin from "./DeviceOrigin";
import RouteRequests from "./RouteRequests";
import ConfigurationFiles from "./ConfigurationFiles";
import DraftGuard, { DraftSection } from "./DraftGuard";
import AccountSessions from "./AccountSessions";
import LanCertificate from "./LanCertificate";
import ApplicationUpdate from "./ApplicationUpdate";
import SystemOverview from "./SystemOverview";
import ServiceJournal from "./ServiceJournal";
import MeasurementLab from "./MeasurementLab";
import SerialDiagnostics from "./SerialDiagnostics";
import NetworkDiagnostics from "./NetworkDiagnostics";
import ContainersPanel from "./ContainersPanel";
import MQTTPanel from "./MQTTPanel";
import DDNSPanel from "./DDNSPanel";
import { useLocale } from "./locale";
import { observeViewport } from "./visibleViewport";
import {
  acceptsDevice,
  pages,
  portClientId,
  sectionAt,
  sections,
} from "./sections";
import { usePanelMode } from "./panelMode";
import LocaleProvider from "./LocaleProvider";
import { useCallback, useEffect, useRef, useState } from "react";

import {
  createBrowserRouter,
  RouterProvider,
  Link,
  NavLink,
  useLocation,
  useNavigate,
} from "react-router";
import { FailureReport, SystemPanel } from "./AdministrationPanels";
import SQMPanel from "./SQMPanel";
import WANProfilePanel from "./WANProfilePanel";
import LANPanel from "./LANPanel";
import LANSegments from "./LANSegments";
import LANDNSPanel from "./LANDNSPanel";
import DHCPReservationsPanel from "./DHCPReservationsPanel";
import ReservationsProvider from "./ReservationsProvider";
import DHCPLeasesPanel from "./DHCPLeasesPanel";
import LANNeighborsPanel from "./LANNeighborsPanel";
import IGDPanel from "./IGDPanel";
import DeviceRegistryPanel from "./DeviceRegistryPanel";
import PathEditor from "./PathEditor";
import ReservePanel from "./ReservePanel";
import FirewallPanel from "./FirewallPanel";
import VPNPanel from "./VPNPanel";
import ZapretPanel from "./ZapretPanel";
import ProxySubscriptionPanel from "./ProxySubscriptionPanel";
import AdministratorSession from "./AdministratorSession";
import AuthProvider from "./AuthProvider";
import ConfigurationOperationProvider from "./ConfigurationOperationProvider";
import ConfigAuditPanel from "./ConfigAuditPanel";
import { apiFetch } from "./api";
import { useApi, useAuth, type Access } from "./auth";
import Dashboard from "./Dashboard";
import PortRoleChange from "./PortRoleChange";
import WANDiagnosticPanel from "./WANDiagnosticPanel";
import type { InternetCheck } from "./wanStatus";

const CHECK_INTERVAL_MS = 5_000;
const REQUEST_TIMEOUT_MS = 4_000;
const NETWORK_REQUEST_TIMEOUT_MS = 4_000;

type InterfaceHardware = {
  presence: "present" | "missing" | "unknown";
  kind: string;
  device_id?: string;
  path?: string;
  physical_port?: string;
  driver?: string;
  duplex?: string;
  physical_wan_eligible: boolean;
};

const interfaceKinds: Record<string, string> = {
  ethernet: "Physical Ethernet",
  wifi: "Wi-Fi",
  bridge: "Bridge",
  vlan: "VLAN",
  virtual: "Virtual interface",
  tunnel: "Tunnel",
  unknown: "Unknown interface type",
};

type NetworkInterface = {
  name: string;
  operational_state: string;
  carrier: boolean | null;
  speed_mbps: number | null;
  hardware?: InterfaceHardware;
};

type NetworkInterfaceResponse = { interfaces: NetworkInterface[] };

type NetworkDHCPStatus = {
  interface: string;
  link_state: string;
  lease_state: "leased" | "link_down" | "waiting";
  addresses: string[];
  gateway: string;
  dns: string[];
};

type HealthState =
  | { status: "checking"; checkedAt: null }
  | { status: "online"; checkedAt: Date }
  | { status: "offline"; checkedAt: Date };

function isHealthyResponse(value: unknown): value is { status: "ok" } {
  return (
    typeof value === "object" &&
    value !== null &&
    "status" in value &&
    value.status === "ok"
  );
}

function isNetworkInterface(value: unknown): value is NetworkInterface {
  if (typeof value !== "object" || value === null || !("name" in value)) {
    return false;
  }

  return (
    typeof value.name === "string" &&
    "operational_state" in value &&
    typeof value.operational_state === "string" &&
    "carrier" in value &&
    (typeof value.carrier === "boolean" || value.carrier === null) &&
    "speed_mbps" in value &&
    (value.speed_mbps === null ||
      (typeof value.speed_mbps === "number" &&
        Number.isInteger(value.speed_mbps) &&
        value.speed_mbps > 0)) &&
    (!("hardware" in value) || isInterfaceHardware(value.hardware))
  );
}

function isInterfaceHardware(value: unknown): value is InterfaceHardware {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const hardware = value as Record<string, unknown>;
  return (
    (hardware.presence === "present" ||
      hardware.presence === "missing" ||
      hardware.presence === "unknown") &&
    typeof hardware.kind === "string" &&
    Object.hasOwn(interfaceKinds, hardware.kind) &&
    typeof hardware.physical_wan_eligible === "boolean" &&
    ["device_id", "path", "physical_port", "driver", "duplex"].every(
      (field) =>
        hardware[field] === undefined || typeof hardware[field] === "string",
    )
  );
}

function canSelectPhysicalWAN(link: NetworkInterface): boolean {
  return (
    link.hardware?.presence === "present" &&
    link.hardware.kind === "ethernet" &&
    link.hardware.physical_wan_eligible
  );
}

function isNetworkInterfaceResponse(
  value: unknown,
): value is NetworkInterfaceResponse {
  return (
    typeof value === "object" &&
    value !== null &&
    "interfaces" in value &&
    Array.isArray(value.interfaces) &&
    value.interfaces.every(isNetworkInterface)
  );
}

function isNetworkDHCPStatus(value: unknown): value is NetworkDHCPStatus {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  return (
    "interface" in value &&
    typeof value.interface === "string" &&
    "link_state" in value &&
    typeof value.link_state === "string" &&
    "lease_state" in value &&
    (value.lease_state === "leased" ||
      value.lease_state === "link_down" ||
      value.lease_state === "waiting") &&
    "addresses" in value &&
    Array.isArray(value.addresses) &&
    value.addresses.every((address) => typeof address === "string") &&
    "gateway" in value &&
    typeof value.gateway === "string" &&
    "dns" in value &&
    Array.isArray(value.dns) &&
    value.dns.every((server) => typeof server === "string")
  );
}

function formatTime(value: Date, language: string): string {
  return new Intl.DateTimeFormat(language, {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  }).format(value);
}

async function requestHealth(
  signal: AbortSignal,
): Promise<Exclude<HealthState, { status: "checking" }>> {
  try {
    const response = await apiFetch("/healthz", {
      signal,
      method: "GET",
      headers: { Accept: "application/json" },
      timeoutMs: REQUEST_TIMEOUT_MS,
    });

    if (!response.ok || !isHealthyResponse(await response.json())) {
      throw new Error("The API returned an unexpected health response.");
    }

    return { status: "online", checkedAt: new Date() };
  } catch {
    return { status: "offline", checkedAt: new Date() };
  }
}

const router = createBrowserRouter([
  { path: "*", element: <RouterApp />, errorElement: <PanelRecovery /> },
]);

function PanelRecovery() {
  const { t } = useLocale();
  return (
    <main className="main-content">
      <h1>{t("The panel could not be displayed")}</h1>
      <p role="alert">
        {t("Check any operation in progress before trying again.")}
      </p>
      <a className="refresh-button" href="/?ui=classic">
        {t("Open the classic panel")}
      </a>
    </main>
  );
}

export default function App() {
  useEffect(observeViewport, []);
  return (
    <LocaleProvider>
      <AuthProvider>
        <RouterProvider
          router={router}
          flushSync={(commit) => void flushSync(commit)}
        />
      </AuthProvider>
    </LocaleProvider>
  );
}

function useDesktopWidth(width = 1024) {
  const [wide, setWide] = useState(
    () => window.matchMedia?.(`(min-width: ${width}px)`).matches ?? false,
  );
  useEffect(() => {
    const media = window.matchMedia?.(`(min-width: ${width}px)`);
    if (!media) return;
    const update = () => setWide(media.matches);
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, [width]);
  return wide;
}

function RouterApp() {
  const { t, language, locale, changeLocale } = useLocale();
  const [mode, setMode] = usePanelMode();
  const { access, sessionKey, sessionRevoked, deviceLinks } = useAuth();
  const authorized = access === "signed-in";
  const wide = useDesktopWidth();
  const docked = useDesktopWidth(1280);
  // Filters live only in this tab and session. A route change may unmount the list.
  const [registry, setRegistry] = useState({
    sessionKey,
    search: "",
    filter: "all",
  });
  if (registry.sessionKey !== sessionKey)
    setRegistry({ sessionKey, search: "", filter: "all" });
  const [objectSlot, setObjectSlot] = useState<HTMLDivElement | null>(null);
  const workbench = mode === "workstation" && authorized;
  const desktop = workbench && wide;
  const pocket = workbench && !wide;
  const [searchSlot, setSearchSlot] = useState<HTMLDivElement | null>(null);
  const [sideSlot, setSideSlot] = useState<HTMLDivElement | null>(null);
  const [operationSlot, setOperationSlot] = useState<HTMLDivElement | null>(
    null,
  );
  const [quickSlot, setQuickSlot] = useState<HTMLDivElement | null>(null);
  const [toolbar, setToolbar] = useState<HTMLDivElement | null>(null);
  const [collapsedAt, collapse] = useState<number>();
  const collapsed = desktop && collapsedAt === sessionKey;
  const location = useLocation();
  const navigate = useNavigate();
  const currentPage = sectionAt(location.pathname);
  const path = currentPage?.path;
  const accessScreen = mode === "workstation" && !authorized;
  const observeHealth = path === "/" || accessScreen;
  const device = authorized
    ? deviceLinks.get(location.state?.deviceRef)
    : undefined;
  const expiredLink =
    authorized &&
    !device &&
    (location.state?.deviceRef ||
      location.state?.deviceId ||
      location.state?.isolated);
  const [restoreStatus, setRestoreStatus] = useState<{
    after: number;
    messages: string[];
  }>();
  const [internetCheck, setInternetCheck] = useState<{
    sessionKey: number;
    result: InternetCheck;
  }>();
  const heading = useRef<HTMLHeadingElement>(null);
  const previousPath = useRef(path);
  const pageTitle = accessScreen
    ? t(access === "must-change" ? "Change password" : "Router access")
    : t(currentPage?.title ?? "Page not found");
  useEffect(() => {
    document.title = `${pageTitle} — Debian Router`;
  }, [pageTitle]);

  useEffect(() => {
    if (previousPath.current !== path) heading.current?.focus();
    previousPath.current = path;
  }, [path]);

  const [health, setHealth] = useState<HealthState>({
    status: "checking",
    checkedAt: null,
  });
  const [isChecking, setIsChecking] = useState(true);
  const healthRequest = useRef<AbortController | null>(null);
  const checkHealth = useCallback(async (manual = false) => {
    if (document.hidden || healthRequest.current) return;
    const request = new AbortController();
    healthRequest.current = request;
    if (manual) setIsChecking(true);
    const nextHealth = await requestHealth(request.signal);
    if (request.signal.aborted) return;
    healthRequest.current = null;
    setHealth(nextHealth);
    setIsChecking(false);
  }, []);

  useEffect(() => {
    if (!observeHealth) return;
    const updateHealth = () => void checkHealth();
    updateHealth();
    const stop = visibleInterval(updateHealth, CHECK_INTERVAL_MS);

    return () => {
      healthRequest.current?.abort();
      healthRequest.current = null;
      stop();
    };
  }, [observeHealth, checkHealth]);

  const statusLabel = {
    checking: "Checking connection",
    online: "API online",
    offline: "Connection lost",
  }[health.status];

  const statusMessage = {
    checking: "Connecting to the router API…",
    online: "The router API is responding normally.",
    offline: "The router API is not responding. We’ll retry automatically.",
  }[health.status];

  return (
    <div
      className="page-shell"
      data-shell={mode}
      data-desk={desktop || undefined}
      data-pocket={pocket || undefined}
      data-collapsed={collapsed || undefined}
    >
      <button
        type="button"
        className="skip-navigation"
        onClick={() => heading.current?.focus()}
      >
        {t("Skip to page content")}
      </button>
      <header className="topbar">
        {desktop && (
          <MenuControl
            collapsed={collapsed}
            toggle={() => collapse(collapsed ? undefined : sessionKey)}
          />
        )}
        <Link
          className="brand"
          to="/"
          aria-label={t(
            mode === "workstation" ? "B5 Router OS home" : "Debian Router home",
          )}
        >
          <span className="brand-mark" aria-hidden="true">
            <span />
            <span />
            <span />
          </span>
          <span className="brand-name">
            {mode === "workstation" ? (
              <>
                <span>B5</span> Router OS
              </>
            ) : (
              "Debian Router"
            )}
          </span>
        </Link>
        {workbench && <div className="search-slot" ref={setSearchSlot} />}
        <label className="panel-choice">
          <span>{t("Panel layout")}</span>
          <select
            value={mode}
            onChange={(event) =>
              setMode(
                event.target.value === "workstation"
                  ? "workstation"
                  : "classic",
              )
            }
          >
            <option value="classic">{t("Classic")}</option>
            <option value="workstation">{t("Workstation (preview)")}</option>
          </select>
        </label>
        <label className="locale-control">
          <span>{t("Language")}</span>
          <select
            value={locale}
            onChange={(event) =>
              changeLocale(event.target.value === "ru" ? "ru" : "en")
            }
          >
            <option value="en" lang="en">
              English
            </option>
            <option value="ru" lang="ru">
              Русский
            </option>
          </select>
        </label>
        {workbench && <div className="side-slot" ref={setSideSlot} />}
        {desktop && <div className="work-session" ref={setToolbar} />}
      </header>
      {workbench && <div className="operation-slot" ref={setOperationSlot} />}

      {desktop ? (
        <SectionMenu />
      ) : (
        mode === "classic" && <PageNavigation key={location.key} />
      )}
      <main
        className={
          accessScreen
            ? "main-content session-screen"
            : authorized && path === "/"
              ? "main-content topology-page"
              : "main-content"
        }
      >
        {desktop && currentPage && (
          <p className="work-crumb">
            {t(currentPage.group)} <span>/</span> {pageTitle}
          </p>
        )}
        <h1 ref={heading} tabIndex={-1}>
          {pageTitle}
        </h1>
        <AdministratorSession
          toolbar={desktop ? toolbar : null}
          onSignedIn={() =>
            // Commit the landing route before the new session opens tabs.
            void navigate("/", { replace: true, flushSync: true })
          }
        />
        {!accessScreen && path === undefined && (
          <p>
            <Link to="/">{t("Return to overview")}</Link>
          </p>
        )}
        {path === "/system" &&
          access === "signed-out" &&
          restoreStatus?.after === sessionKey && (
            <p role="status">
              {restoreStatus.messages.map((message) => t(message)).join(" ")}
            </p>
          )}
        <div className="api-check" hidden={!observeHealth || authorized}>
          <section className="status-card" aria-labelledby="api-status-title">
            <div className="card-heading">
              <div>
                <p className="eyebrow">{t("SYSTEM SERVICE")}</p>
                <h2 id="api-status-title">{t("Router API")}</h2>
              </div>
              <div
                className={`status-badge status-badge--${health.status}`}
                role="status"
                aria-live="polite"
              >
                <span className="status-dot" aria-hidden="true" />
                <span>{t(statusLabel)}</span>
              </div>
            </div>

            <div className={`status-message status-message--${health.status}`}>
              <span className="message-indicator" aria-hidden="true" />
              <p>{t(statusMessage)}</p>
            </div>

            <div className="card-footer">
              <p className="last-checked">
                {health.checkedAt ? (
                  <>
                    {t("Last checked") + " "}
                    <time>{formatTime(health.checkedAt, language)}</time>
                  </>
                ) : (
                  t("Waiting for the first response…")
                )}
              </p>
              <button
                className="refresh-button"
                type="button"
                onClick={() => void checkHealth(true)}
                disabled={isChecking}
              >
                <span aria-hidden="true">↻</span>
                {t(isChecking ? "Checking…" : "Check now")}
              </button>
            </div>
          </section>

          <p className="polling-note">
            {t("Status refreshes automatically every {seconds} seconds.", {
              seconds: CHECK_INTERVAL_MS / 1_000,
            })}
          </p>
        </div>

        {expiredLink && (
          <section className="status-card expired-selection">
            <p role="status">
              {t("Cannot confirm this client. Reopen its card.")}
            </p>
            <Link to={sections.devices.path}>{t("Devices")}</Link>
          </section>
        )}
        {!accessScreen && (
          <ConfigurationOperationProvider
            key={sessionKey}
            authorized={authorized}
            system={path === "/system"}
          >
            <ReservationsProvider active={authorized && path === "/devices"}>
              <DraftGuard>
                {workbench &&
                  operationSlot &&
                  createPortal(<OperationStrip />, operationSlot)}
                {workbench &&
                  searchSlot &&
                  createPortal(
                    <SectionSearch
                      onSamePage={() => heading.current?.focus()}
                    />,
                    searchSlot,
                  )}
                {workbench &&
                  sideSlot &&
                  createPortal(
                    <CompactInspector section={currentPage} />,
                    sideSlot,
                  )}
                {workbench &&
                  quickSlot &&
                  createPortal(
                    <OpenSections section={currentPage} pocket={pocket} />,
                    quickSlot,
                  )}
                <RouteRequests key={path}>
                  {!expiredLink && (
                    <DeviceOrigin
                      key={
                        device?.deviceId ? location.state?.deviceRef : undefined
                      }
                      binding={device?.binding}
                      id={
                        authorized && acceptsDevice(path)
                          ? device?.deviceId
                          : undefined
                      }
                    >
                      <DraftSection>
                        {path === "/internet" && (
                          <div className="ui-page">
                            <NetworkPortWizard
                              access={access}
                              sessionKey={sessionKey}
                            />
                            {authorized ? (
                              <div className="ui-page">
                                <p>
                                  <Link to={sections.diagnostics.path}>
                                    {t("WAN status and diagnostics")}
                                  </Link>
                                </p>
                                <WANProfilePanel />
                                <SQMPanel />
                              </div>
                            ) : (
                              <LockedPanel title={t("Static IPv4 settings")} />
                            )}
                          </div>
                        )}
                        {authorized ? (
                          <>
                            {path === "/lan" && (
                              <div className="ui-page">
                                <LANPanel />
                                <LANSegments />
                                <LANDNSPanel />
                              </div>
                            )}
                            {path === "/devices" && (
                              <div className="ui-page">
                                <DeviceRegistryPanel
                                  host={
                                    workbench
                                      ? docked
                                        ? objectSlot
                                        : null
                                      : undefined
                                  }
                                  filters={registry}
                                  updateFilters={(value) =>
                                    setRegistry({ ...value, sessionKey })
                                  }
                                  deviceId={device?.deviceId}
                                  isolated={device?.isolated}
                                  igdFocus={portClientId(location.search)}
                                />
                                <DHCPReservationsPanel />
                                <DHCPLeasesPanel />
                                <InspectorHost.Provider
                                  value={
                                    workbench
                                      ? docked
                                        ? objectSlot
                                        : null
                                      : undefined
                                  }
                                >
                                  <LANNeighborsPanel />
                                </InspectorHost.Provider>
                              </div>
                            )}
                            {(path === "/firewall" || path === "/routing") && (
                              <div className="ui-page">
                                <FirewallPanel routing={path === "/routing"} />
                                {path === "/firewall" && authorized && (
                                  <IGDPanel />
                                )}
                                {path === "/routing" && authorized && (
                                  <>
                                    <ReservePanel />
                                    <PathEditor focus={device?.isolated} />
                                  </>
                                )}
                              </div>
                            )}
                            {path === "/ddns" && (
                              <div className="ui-page">
                                <DDNSPanel />
                              </div>
                            )}
                            {path === "/containers" && (
                              <div className="ui-page">
                                <ContainersPanel />
                              </div>
                            )}
                            {path === "/mqtt" && (
                              <div className="ui-page">
                                <MQTTPanel />
                              </div>
                            )}
                            {path === "/vpn" && (
                              <div className="ui-page">
                                <VPNPanel />
                              </div>
                            )}
                            {path === "/proxy" && (
                              <div className="ui-page">
                                <ProxySubscriptionPanel />
                                <ZapretPanel />
                              </div>
                            )}
                            {path === "/diagnostics" && (
                              <div className="ui-page">
                                <WANDiagnosticPanel
                                  active
                                  onChecked={(result) =>
                                    setInternetCheck({ sessionKey, result })
                                  }
                                />
                                <NetworkDiagnostics />
                                <SerialDiagnostics />
                                <MeasurementLab />
                                <ServiceJournal />
                                <FailureReport />
                              </div>
                            )}
                            {path === "/system" && (
                              <div className="ui-page">
                                <SystemOverview />
                                <ApplicationUpdate />
                                <LanCertificate />
                                <AccountSessions />
                                <ConfigurationFiles key={sessionKey} />
                                <SystemPanel
                                  onRestored={(message) => {
                                    setRestoreStatus({
                                      after: sessionKey + 1,
                                      messages: message,
                                    });
                                    sessionRevoked();
                                  }}
                                />
                                <ConfigAuditPanel />
                              </div>
                            )}
                          </>
                        ) : currentPage?.guest === "locked" ? (
                          <p>
                            {t(
                              "Sign in as administrator to view this section.",
                            )}
                          </p>
                        ) : null}
                        {((path === "/" && authorized) ||
                          currentPage?.guest === "dashboard") && (
                          <InspectorHost.Provider
                            value={
                              workbench &&
                              (path === "/" || path === "/monitoring")
                                ? docked
                                  ? objectSlot
                                  : null
                                : undefined
                            }
                          >
                            <Dashboard
                              authorized={authorized}
                              sessionKey={sessionKey}
                              view={
                                path === "/"
                                  ? "overview"
                                  : path === "/services"
                                    ? "services"
                                    : "monitoring"
                              }
                              health={health.status}
                              checkedAt={health.checkedAt ?? undefined}
                              internetCheck={
                                internetCheck?.sessionKey === sessionKey
                                  ? internetCheck.result
                                  : undefined
                              }
                            />
                          </InspectorHost.Provider>
                        )}
                      </DraftSection>
                    </DeviceOrigin>
                  )}
                </RouteRequests>
              </DraftGuard>
            </ReservationsProvider>
          </ConfigurationOperationProvider>
        )}
      </main>

      {desktop && (
        <aside className="work-inspector" aria-label={t("Inspector")}>
          <div className="object-slot" ref={setObjectSlot} />
          <SectionInspector section={currentPage} />
        </aside>
      )}
      {workbench && <div className="quick-slot" ref={setQuickSlot} />}
      {!pocket && (
        <footer className="page-footer">
          {desktop ? (
            <>
              <span className="work-connected">{t("Active session")}</span>
              {health.checkedAt && (
                <span>
                  {t("Last API check")}{" "}
                  <time dateTime={health.checkedAt.toISOString()}>
                    {formatTime(health.checkedAt, language)}
                  </time>{" "}
                  · {t(statusLabel)}
                </span>
              )}
              <span className="work-route">
                <code>{path ?? "—"}</code>
              </span>
              <span>Ctrl / ⌘ K · {t("Search sections")}</span>
            </>
          ) : (
            <>
              <span>
                {mode === "workstation" ? "B5 Router OS" : "Debian Router"}
              </span>
              <span>{t("Local device status")}</span>
            </>
          )}
        </footer>
      )}
    </div>
  );
}

function PageNavigation() {
  const { t } = useLocale();
  const [open, setOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  return (
    <div
      className="navigation-shell"
      onKeyDown={(event) => {
        if (event.key === "Escape" && open) {
          setOpen(false);
          toggle.current?.focus();
        }
      }}
    >
      <button
        ref={toggle}
        type="button"
        className="refresh-button navigation-toggle"
        aria-controls="page-navigation"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {t("Menu")}
      </button>
      <nav
        className="page-navigation"
        id="page-navigation"
        aria-label={t("Sections")}
        data-open={open}
      >
        {pages.map(({ path, title }) => (
          <NavLink key={path} to={path} end caseSensitive>
            {t(title)}
          </NavLink>
        ))}
      </nav>
    </div>
  );
}

function LockedPanel({ title }: { title: string }) {
  return (
    <section className="static-wan-card" aria-label={title}>
      <h2>{title}</h2>
    </section>
  );
}

function NetworkPortWizard({
  access,
  sessionKey,
}: {
  access: Access;
  sessionKey: number;
}) {
  const { t } = useLocale();
  const message = {
    checking: "Checking administrator session…",
    "signed-out": "Sign in to view network interfaces and DHCP status.",
    "must-change":
      "Change the initial administrator password, then sign in again to view network details.",
    unavailable: "Unable to check access. Retrying…",
  };

  return (
    <section className="port-card" aria-labelledby="port-wizard-title">
      <h2 id="port-wizard-title">{t("Choose WAN and LAN ports")}</h2>
      {access === "signed-in" ? (
        <NetworkPortSelection key={sessionKey} />
      ) : (
        <p className="port-feedback" aria-live="polite">
          {t(message[access])}
        </p>
      )}
    </section>
  );
}

function NetworkPortSelection() {
  const { t, measure } = useLocale();
  const api = useApi();
  const [interfaces, setInterfaces] = useState<NetworkInterface[] | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [linkBaseline, setLinkBaseline] = useState<NetworkInterface[] | null>(
    null,
  );
  const [wanInterface, setWanInterface] = useState("");
  const [lanInterface, setLanInterface] = useState("");
  const [selectionAccepted, setSelectionAccepted] = useState(false);
  const [roleControlAvailable, setRoleControlAvailable] = useState(false);
  const [dhcpStatus, setDHCPStatus] = useState<NetworkDHCPStatus | null>(null);
  const [dhcpLoading, setDHCPLoading] = useState(false);
  const [dhcpError, setDHCPError] = useState(false);

  const refreshInterfaces = useCallback(async () => {
    try {
      const response = await api("/api/network/interfaces", {
        method: "GET",
        headers: { Accept: "application/json" },
        timeoutMs: NETWORK_REQUEST_TIMEOUT_MS,
      });
      const value: unknown = await response.json();
      if (!response.ok || !isNetworkInterfaceResponse(value)) {
        throw new Error("The API returned an unexpected interface response.");
      }

      setInterfaces(value.interfaces);
      setLoadError(false);
      setWanInterface((current) =>
        value.interfaces.some(
          (networkInterface) =>
            networkInterface.name === current &&
            canSelectPhysicalWAN(networkInterface),
        )
          ? current
          : "",
      );
      setLanInterface((current) =>
        value.interfaces.some(
          (networkInterface) =>
            networkInterface.name === current &&
            networkInterface.hardware?.presence !== "missing",
        )
          ? current
          : "",
      );
      setSelectionAccepted(false);
      setDHCPStatus(null);
      setDHCPError(false);
    } catch {
      setLoadError(true);
      setInterfaces(null);
      setWanInterface("");
      setLanInterface("");
      setSelectionAccepted(false);
      setDHCPStatus(null);
      setDHCPError(false);
    } finally {
      setIsLoading(false);
    }
  }, [api]);

  const refreshDHCPStatus = useCallback(
    async (interfaceName: string) => {
      setDHCPLoading(true);
      try {
        const response = await api(
          "/api/network/dhcp?interface=" + encodeURIComponent(interfaceName),
          {
            method: "GET",
            headers: { Accept: "application/json" },
            timeoutMs: NETWORK_REQUEST_TIMEOUT_MS,
          },
        );
        const value: unknown = await response.json();
        if (
          !response.ok ||
          !isNetworkDHCPStatus(value) ||
          value.interface !== interfaceName
        ) {
          throw new Error("The API returned an unexpected DHCP response.");
        }
        setDHCPStatus(value);
        setDHCPError(false);
      } catch {
        setDHCPStatus(null);
        setDHCPError(true);
      } finally {
        setDHCPLoading(false);
      }
    },
    [api],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void refreshInterfaces();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [refreshInterfaces]);

  useEffect(() => {
    if (!selectionAccepted || wanInterface === "") {
      return;
    }
    const initialCheck = window.setTimeout(
      () => void refreshDHCPStatus(wanInterface),
      0,
    );
    const stop = visibleInterval(
      () => void refreshDHCPStatus(wanInterface),
      CHECK_INTERVAL_MS,
    );
    return () => {
      window.clearTimeout(initialCheck);
      stop();
    };
  }, [refreshDHCPStatus, selectionAccepted, wanInterface]);

  const selectedInterfacesAreDifferent =
    wanInterface !== "" &&
    lanInterface !== "" &&
    wanInterface !== lanInterface &&
    interfaces?.some(
      (networkInterface) =>
        networkInterface.name === wanInterface &&
        canSelectPhysicalWAN(networkInterface),
    ) === true &&
    interfaces?.some(
      (networkInterface) => networkInterface.name === lanInterface,
    ) === true;

  const sameInterfaceSelected =
    wanInterface !== "" && lanInterface !== "" && wanInterface === lanInterface;

  const baselinePorts = new Map(
    linkBaseline?.flatMap((link) => {
      const id = link.hardware?.device_id;
      return id && canIdentifyPort(link) ? [[id, link] as const] : [];
    }),
  );
  const missingPorts =
    interfaces === null
      ? []
      : [...baselinePorts].filter(
          ([id, previous]) =>
            !interfaces.some(
              (link) =>
                link.hardware?.device_id === id || link.name === previous.name,
            ),
        );

  function updateWanInterface(value: string) {
    setWanInterface(value);
    setSelectionAccepted(false);
    setDHCPStatus(null);
    setDHCPError(false);
  }

  function updateLanInterface(value: string) {
    setLanInterface(value);
    setSelectionAccepted(false);
  }

  return (
    <>
      <div className="port-card-heading">
        <div>
          <p className="port-description">
            {t(
              "Review live link information and select two different interfaces.",
            )}
          </p>
        </div>
        <button
          className="refresh-button"
          type="button"
          onClick={() => {
            setIsLoading(true);
            setLoadError(false);
            void refreshInterfaces();
          }}
          disabled={isLoading}
        >
          <span aria-hidden="true">↻</span>
          {isLoading ? t("Reading ports…") : t("Refresh ports")}
        </button>
      </div>

      {isLoading && interfaces === null && (
        <p className="port-feedback" aria-live="polite">
          {t("Reading network interfaces…")}
        </p>
      )}
      {loadError && (
        <p className="port-feedback port-feedback--error" role="alert">
          {t("Interface status is unavailable. Refresh to try again.")}
        </p>
      )}
      {!isLoading && !loadError && interfaces?.length === 0 && (
        <p className="port-feedback" aria-live="polite">
          {t("No network interfaces are available.")}
        </p>
      )}

      {interfaces !== null &&
        (linkBaseline !== null || interfaces.some(canIdentifyPort)) && (
          <div className="port-card-heading">
            <div className="port-description" aria-live="polite">
              {linkBaseline === null
                ? t("Capture link states to identify a physical port.")
                : t(
                    "After changing the cable connection on the spare port, refresh ports to compare link states.",
                  )}
            </div>
            <button
              type="button"
              className="refresh-button"
              disabled={isLoading}
              onClick={() =>
                setLinkBaseline(linkBaseline === null ? interfaces : null)
              }
            >
              {t(
                linkBaseline === null
                  ? "Capture link states"
                  : "Clear link comparison",
              )}
            </button>
          </div>
        )}

      {missingPorts.length > 0 && (
        <ul className="interface-list" aria-label={t("Missing ports")}>
          {missingPorts.map(([id, link]) => (
            <li className="interface-row" key={id}>
              <strong>{link.name}</strong>
              <span>{t("Device missing")}</span>
            </li>
          ))}
        </ul>
      )}

      {interfaces !== null && interfaces.length > 0 && (
        <>
          <ul
            className="interface-list"
            aria-label={t("Available network interfaces")}
          >
            {interfaces.map((networkInterface) => {
              const hardware = networkInterface.hardware;
              const baseline = hardware?.device_id
                ? baselinePorts.get(hardware.device_id)
                : undefined;
              const carrierChanged =
                baseline &&
                baseline.carrier !== null &&
                networkInterface.carrier !== null &&
                baseline.carrier !== networkInterface.carrier;
              return (
                <li className="interface-row" key={networkInterface.name}>
                  <div className="interface-name">
                    <strong>{networkInterface.name}</strong>
                    {hardware && (
                      <span>{t(interfaceKinds[hardware.kind])}</span>
                    )}
                    {hardware?.path && (
                      <code className="interface-path">{hardware.path}</code>
                    )}
                    {hardware?.physical_port && (
                      <code>{hardware.physical_port}</code>
                    )}
                    <span>{t(networkInterface.operational_state)}</span>
                  </div>
                  <div className="interface-link">
                    <span
                      className={`link-badge link-badge--${networkInterface.carrier === true ? "up" : networkInterface.carrier === false ? "down" : "unknown"}`}
                    >
                      {t(formatLinkState(networkInterface))}
                    </span>
                    <span className="interface-speed">
                      {networkInterface.speed_mbps === null
                        ? t(
                            networkInterface.carrier === false
                              ? "No negotiated speed"
                              : "Speed unknown",
                          )
                        : measure(networkInterface.speed_mbps, "Mbps")}
                    </span>
                    {carrierChanged && <strong>{t("Link changed")}</strong>}
                  </div>
                </li>
              );
            })}
          </ul>

          <div className="port-selection">
            <label className="port-field" htmlFor="wan-interface">
              <span id="wan-interface-label">{t("WAN interface")}</span>
              <select
                id="wan-interface"
                aria-labelledby="wan-interface-label"
                value={wanInterface}
                onChange={(event) => updateWanInterface(event.target.value)}
              >
                <option value="">{t("Select an interface")}</option>
                {interfaces
                  .filter(canSelectPhysicalWAN)
                  .map((networkInterface) => (
                    <option
                      key={networkInterface.name}
                      value={networkInterface.name}
                    >
                      {networkInterface.name}
                    </option>
                  ))}
              </select>
            </label>
            <label className="port-field" htmlFor="lan-interface">
              <span id="lan-interface-label">{t("LAN interface")}</span>
              <select
                id="lan-interface"
                aria-labelledby="lan-interface-label"
                value={lanInterface}
                onChange={(event) => updateLanInterface(event.target.value)}
              >
                <option value="">{t("Select an interface")}</option>
                {interfaces
                  .filter((link) => link.hardware?.presence !== "missing")
                  .map((networkInterface) => (
                    <option
                      key={networkInterface.name}
                      value={networkInterface.name}
                    >
                      {networkInterface.name}
                    </option>
                  ))}
              </select>
            </label>
          </div>

          <PortRoleChange
            wan={interfaces.find(({ name }) => name === wanInterface)}
            lan={interfaces.find(({ name }) => name === lanInterface)}
            onAvailable={setRoleControlAvailable}
          />
          {sameInterfaceSelected && (
            <p className="port-feedback port-feedback--error" role="alert">
              {t("WAN and LAN must use different interfaces.")}
            </p>
          )}
          {!roleControlAvailable && (
            <div className="port-action-row">
              <p className="port-help">
                {t(
                  "This confirms the selection in the page only. It does not change network settings.",
                )}
              </p>
              <button
                className="refresh-button"
                type="button"
                disabled={!selectedInterfacesAreDifferent}
                onClick={() => setSelectionAccepted(true)}
              >
                {t("Confirm selection")}
              </button>
            </div>
          )}
          {!roleControlAvailable &&
            selectionAccepted &&
            selectedInterfacesAreDifferent && (
              <>
                <p
                  className="port-feedback port-feedback--success"
                  role="status"
                >
                  {t(
                    "Port selection accepted. Network settings have not been applied.",
                  )}
                </p>
                <section aria-labelledby="wan-dhcp-title">
                  <h3 id="wan-dhcp-title">{t("WAN DHCP status")}</h3>
                  {dhcpLoading && dhcpStatus === null && (
                    <p className="port-feedback" role="status">
                      {t("Reading the current WAN DHCP lease…")}
                    </p>
                  )}
                  {dhcpError && (
                    <p
                      className="port-feedback port-feedback--error"
                      role="alert"
                    >
                      {t(
                        "WAN DHCP status is unavailable. Refresh to try again.",
                      )}
                    </p>
                  )}
                  {dhcpStatus !== null && (
                    <div aria-live="polite">
                      <p>
                        {dhcpStatus.lease_state === "leased"
                          ? t("DHCP lease acquired")
                          : dhcpStatus.lease_state === "link_down"
                            ? t("WAN link is down")
                            : t("Waiting for a DHCP lease")}
                      </p>
                      <p>
                        {t("Address:") + " "}
                        {dhcpStatus.addresses.join(", ") || "—"}
                      </p>
                      <p>
                        {t("Gateway:") + " "}
                        {dhcpStatus.gateway || "—"}
                      </p>
                      <p>DNS: {dhcpStatus.dns.join(", ") || "—"}</p>
                    </div>
                  )}
                  <button
                    className="refresh-button"
                    type="button"
                    disabled={dhcpLoading}
                    onClick={() => void refreshDHCPStatus(wanInterface)}
                  >
                    {dhcpLoading ? t("Refreshing…") : t("Refresh DHCP status")}
                  </button>
                  <p className="port-help">
                    {t(
                      "Status is read from systemd-networkd. This page does not apply or change network settings.",
                    )}
                  </p>
                </section>
              </>
            )}
        </>
      )}
    </>
  );
}

function formatLinkState(networkInterface: NetworkInterface): string {
  if (networkInterface.hardware?.presence === "missing") {
    return "Device missing";
  }
  if (networkInterface.carrier === true) {
    return "Link detected";
  }
  if (networkInterface.carrier === false) {
    return "No link";
  }
  return "Link unknown";
}

function canIdentifyPort(link: NetworkInterface): boolean {
  return canSelectPhysicalWAN(link) && Boolean(link.hardware?.device_id);
}
