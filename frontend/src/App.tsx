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
import DiagnosticWorkspace from "./DiagnosticWorkspace";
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
import {
  useCallback,
  useMemo,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

import {
  createBrowserRouter,
  RouterProvider,
  Link,
  NavLink,
  useLocation,
  useNavigate,
} from "react-router";
import { SystemPanel } from "./AdministrationPanels";
import SQMPanel from "./SQMPanel";
import WANProfilePanel from "./WANProfilePanel";
import LANPanel from "./LANPanel";
import LANSegments from "./LANSegments";
import LANDNSPanel from "./LANDNSPanel";
import ReservationsProvider from "./ReservationsProvider";
import IGDPanel from "./IGDPanel";
import DeviceWorkspace from "./DeviceWorkspace";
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
import { useAuth } from "./auth";
import Dashboard from "./Dashboard";
import NetworkPortWizard from "./NetworkPortWizard";
import type { InternetCheck } from "./wanStatus";

const CHECK_INTERVAL_MS = 5_000;
const REQUEST_TIMEOUT_MS = 4_000;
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
  const updateSession = useMemo(() => ({ sessionKey }), [sessionKey]);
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

  // Focus the destination before it can accept input. A later effect could
  // steal the first keystroke from a field that already received focus.
  useLayoutEffect(() => {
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
                              host={
                                workbench
                                  ? docked
                                    ? objectSlot
                                    : null
                                  : undefined
                              }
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
                                <WANProfilePanel workstation={workbench} />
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
                                <DeviceWorkspace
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
                              </div>
                            )}
                            {(path === "/firewall" || path === "/routing") && (
                              <div className="ui-page">
                                <FirewallPanel routing={path === "/routing"} />
                                {path === "/firewall" && authorized && (
                                  <IGDPanel
                                    focus={portClientId(location.search)}
                                  />
                                )}
                                {path === "/routing" && authorized && (
                                  <>
                                    <ReservePanel />
                                    <PathEditor
                                      key={device?.isolated ?? "all"}
                                      focus={device?.isolated}
                                    />
                                  </>
                                )}
                              </div>
                            )}
                            {path === "/ddns" && (
                              <div className="ui-page">
                                <DDNSPanel workstation={workbench} />
                              </div>
                            )}
                            {path === "/containers" && (
                              <div className="ui-page">
                                <ContainersPanel workstation={workbench} />
                              </div>
                            )}
                            {path === "/mqtt" && (
                              <div className="ui-page">
                                <MQTTPanel workstation={workbench} />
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
                              <DiagnosticWorkspace
                                key={String(workbench)}
                                workstation={workbench}
                                onChecked={(result) =>
                                  setInternetCheck({ sessionKey, result })
                                }
                              />
                            )}
                            {path === "/system" && (
                              <div className="ui-page">
                                <SystemOverview />
                                <ApplicationUpdate
                                  key={sessionKey}
                                  session={updateSession}
                                />
                                <LanCertificate />
                                <AccountSessions />
                                <ConfigurationFiles key={sessionKey} />
                                <SystemPanel
                                  key={sessionKey}
                                  onRestored={(message) => {
                                    setRestoreStatus({
                                      after: sessionKey + 1,
                                      messages: message,
                                    });
                                    sessionRevoked();
                                  }}
                                />
                                <ConfigAuditPanel key={sessionKey} />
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
                              (path === "/" ||
                                path === "/monitoring" ||
                                path === "/services")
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
