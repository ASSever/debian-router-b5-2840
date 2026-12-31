import DialogNetworkLink from "./DialogNetworkLink";
import { useOperation } from "./configurationOperation";
import { usePanelDialog } from "./usePanelDialog";
import { useEffect, useRef, useState } from "react";
import { NavLink, useNavigate } from "react-router";
import { groups, pages } from "./sections";
import { useLocale } from "./locale";
import { russian } from "./messages";

type Section = (typeof pages)[number];
const descriptions: Record<
  Section["path"],
  { icon: string; aliases: string; detail: string }
> = {
  "/": {
    icon: "M3 4h18v13H3z M9 21h6m-3-4v4 M7 12l3-3 3 2 4-4",
    aliases: "dashboard status сводка состояние дашборд",
    detail: "Connections, services and current traffic",
  },
  "/monitoring": {
    icon: "M2 12h5l3-8 4 16 3-8h5",
    aliases: "metrics cpu ram graphs память нагрузка графики история",
    detail: "Resource usage and history",
  },
  "/diagnostics": {
    icon: "M16 16l5 5 M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0 M7 10h6 M10 7v6",
    aliases:
      "ping dns traceroute logs journal pcap rs232 журнал логи захват проверка",
    detail: "Connectivity tests, packet capture and service logs",
  },
  "/internet": {
    icon: "M2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20 M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0",
    aliases:
      "wan pppoe sqm dhcp ports provider провайдер порт скорость интерфейсы",
    detail: "WAN, port roles and bandwidth limits",
  },
  "/lan": {
    icon: "M8 3h8v6H8z M12 9v4 M5 16v-3h14v3 M2 16h6v5H2z M16 16h6v5h-6z",
    aliases:
      "local network dns dhcp segments адрес подсеть сегменты локальная сеть",
    detail: "Local addresses, DHCP, DNS and network segments",
  },
  "/devices": {
    icon: "M3 5h12v10H3z M9 15v4M5 19h8 M17 8h5v12h-5z",
    aliases:
      "clients dhcp leases mac igd reservations клиенты аренда резервации",
    detail: "Clients, addresses and reservations",
  },
  "/firewall": {
    icon: "M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M8 12l3 3 5-6",
    aliases:
      "nat igd upnp zones firewall ports блокировка брандмауэр проброс порты зоны",
    detail: "Access rules, zones and port forwarding",
  },
  "/routing": {
    icon: "M4 6h16l-4-4 M20 6l-4 4 M20 18H4l4 4 M4 18l4-4",
    aliases:
      "routes policy paths failover маршруты правила политики резерв путь",
    detail: "Traffic policies and path selection",
  },
  "/proxy": {
    icon: "M3 5h7v7H3z M14 12h7v7h-7z M10 8h7v4 M14 16H7v-4",
    aliases: "vless hysteria zapret sing-box прокси подписки запрет",
    detail: "Proxy profiles, subscriptions and Zapret",
  },
  "/vpn": {
    icon: "M14 6a5 5 0 1 1-2 8l-7 7H2v-4l7-7a5 5 0 0 1 5-4z M16 9h.1",
    aliases: "wireguard wg tunnel kill switch впн туннель",
    detail: "WireGuard tunnels and VPN protection",
  },
  "/services": {
    icon: "M3 4h18v6H3z M3 14h18v6H3z M6 7h1 M6 17h1",
    aliases: "systemd services сервисы демоны состояние",
    detail: "Service status and available actions",
  },
  "/ddns": {
    icon: "M3 13a5 5 0 0 1 4-5 6 6 0 0 1 12 2 4 4 0 0 1-1 8H7a5 5 0 0 1-4-5z",
    aliases: "dynamic dns domain имя домен динамический",
    detail: "Dynamic DNS updates",
  },
  "/mqtt": {
    icon: "M9 10a3 3 0 1 0 6 0 3 3 0 1 0-6 0 M12 13v8 M6 5q-5 5 0 10 M18 5q5 5 0 10",
    aliases: "home assistant broker telemetry брокер телеметрия",
    detail: "Broker connection and telemetry",
  },
  "/containers": {
    icon: "M12 2l9 5v10l-9 5-9-5V7z M3 7l9 5 9-5 M12 12v10",
    aliases: "docker portainer докер портейнер",
    detail: "Container status and Portainer availability",
  },
  "/system": {
    icon: "M3 6h5m5 0h8M3 12h10m5 0h3M3 18h3m5 0h10 M8 4h5v4H8z M13 10h5v4h-5z M6 16h5v4H6z",
    aliases:
      "backup restore config tls sessions update audit import export certificate настройки аудит резервные копии сеансы обновление сертификат восстановление",
    detail: "Settings, certificates, sessions, backups and updates",
  },
};

export function Glyph({ path }: { path: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      width="16"
      height="16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinejoin="round"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <path d={path} />
    </svg>
  );
}

export function SectionMenu({ replace = false }: { replace?: boolean }) {
  const { t } = useLocale();
  return (
    <nav id="page-navigation" className="work-menu" aria-label={t("Sections")}>
      {groups.map((group) => (
        <div key={group} className="work-group">
          <h2>{t(group)}</h2>
          {pages
            .filter((s) => s.group === group)
            .map((s) => (
              <NavLink
                key={s.path}
                replace={replace}
                end
                caseSensitive
                to={s.path}
              >
                <Glyph path={descriptions[s.path].icon} />
                {t(s.title)}
              </NavLink>
            ))}
        </div>
      ))}
    </nav>
  );
}

function searchText(s: string) {
  return s.toLowerCase().replaceAll("ё", "е").trim();
}

function matches(item: Section, term: string) {
  const { title, path } = item;
  const { aliases, detail } = descriptions[path];
  const label = [title, russian[title], path].map((s) => searchText(s || ""));
  const haystack = searchText(
    [...label, aliases, detail, russian[detail]].join(" "),
  );
  if (label.includes(term)) return 0;
  if (label.some((s) => s.startsWith(term))) return 1;
  return term.split(/\s+/).every((word) => haystack.includes(word)) ? 2 : 3;
}

export function SectionSearch({ onSamePage }: { onSamePage: () => void }) {
  const { t } = useLocale();
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const { dialog: modal, open, dismiss } = usePanelDialog();
  const field = useRef<HTMLInputElement>(null);
  const term = searchText(query);
  const results = pages
    .map((item) => ({ item, rank: matches(item, term) }))
    .filter((r) => r.rank < 3)
    .sort((a, b) => a.rank - b.rank);
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (
        (event.key.toLowerCase() !== "k" && event.code !== "KeyK") ||
        !(event.metaKey || event.ctrlKey) ||
        event.altKey ||
        event.shiftKey ||
        event.isComposing ||
        event.defaultPrevented
      )
        return;
      if (document.querySelector("dialog[open]")) return;
      event.preventDefault();
      open();
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [open]);
  function choose(path: string) {
    const same = location.pathname === path;
    void navigate(path, { replace: true });
    if (same) onSamePage();
  }
  return (
    <>
      <button
        className="work-search"
        type="button"
        aria-label={t("Search sections")}
        aria-keyshortcuts="Control+k Meta+k"
        aria-haspopup="dialog"
        onClick={(e) => open(e.currentTarget)}
      >
        <Glyph path={descriptions["/diagnostics"].icon} />
        <span>{t("Search sections")}…</span>
        <kbd>Ctrl / ⌘ K</kbd>
      </button>
      <dialog
        ref={modal}
        className="ui-dialog section-search"
        aria-labelledby="search-title"
        onClose={() => setQuery("")}
        onCancel={(e) => {
          e.preventDefault();
          dismiss();
        }}
        onKeyDown={(e) => {
          if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
          const rows = Array.from(
            e.currentTarget.querySelectorAll<HTMLButtonElement>(
              ".search-results button",
            ),
          );
          if (!rows.length) return;
          e.preventDefault();
          const index = rows.indexOf(
            document.activeElement as HTMLButtonElement,
          );
          const next =
            index < 0
              ? e.key === "ArrowDown"
                ? 0
                : rows.length - 1
              : index + (e.key === "ArrowDown" ? 1 : -1);
          (rows[next] ?? field.current)?.focus();
        }}
      >
        <div className="work-dialog-title">
          <h2 id="search-title">{t("Search sections")}</h2>
          <button
            className="work-icon"
            type="button"
            aria-label={t("Close search")}
            onClick={dismiss}
          >
            <Glyph path="M5 5l14 14M5 19L19 5" />
          </button>
        </div>
        <ReviewOperation dismiss={dismiss} />
        <input
          data-initial-focus
          ref={field}
          aria-labelledby="search-title"
          autoComplete="off"
          spellCheck={false}
          maxLength={96}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(e) => {
            if (
              e.key === "Enter" &&
              !e.nativeEvent.isComposing &&
              results.length
            ) {
              e.preventDefault();
              choose(results[0].item.path);
            }
          }}
        />
        <div className="search-results">
          {results.length ? (
            results.map(({ item }) => (
              <button
                type="button"
                key={item.path}
                onClick={() => choose(item.path)}
              >
                <Glyph path={descriptions[item.path].icon} />
                {t(item.title)}
                <small>{t(item.group)}</small>
              </button>
            ))
          ) : (
            <p role="status">{t("No matching sections")}</p>
          )}
        </div>
      </dialog>
    </>
  );
}

export function MenuControl({
  collapsed,
  toggle,
}: {
  collapsed: boolean;
  toggle: () => void;
}) {
  const { t } = useLocale();
  const label = t(collapsed ? "Expand menu" : "Collapse menu");
  return (
    <button
      type="button"
      className="work-icon"
      aria-label={label}
      title={label}
      aria-controls="page-navigation"
      aria-expanded={!collapsed}
      onClick={toggle}
    >
      <Glyph path="M3 5h18M3 12h18M3 19h18" />
    </button>
  );
}

export function SectionInspector({ section }: { section?: Section }) {
  const { t } = useLocale();
  return (
    <>
      <div className="inspector-heading">
        <span>
          {t("Inspector")}
          {section && " / " + t(section.group)}
        </span>
        <h2>{t(section?.title ?? "Page not found")}</h2>
      </div>
      {section && (
        <div className="inspector-part">
          <h3>{t("Current section")}</h3>
          <p>{t(descriptions[section.path].detail)}</p>
          <dl>
            <div>
              <dt>{t("Section address")}</dt>
              <dd>
                <code>{section.path}</code>
              </dd>
            </div>
          </dl>
        </div>
      )}
      <div className="inspector-part">
        <h3>{t("Keyboard shortcuts")}</h3>
        <dl>
          {(
            [
              ["Search sections", "Ctrl / ⌘ K"],
              ["Choose a section", "↑ ↓"],
              ["Open section", "Enter"],
              ["Close search", "Esc"],
            ] as const
          ).map(([label, shortcut]) => (
            <div key={label}>
              <dt>{t(label)}</dt>
              <dd>
                <kbd>{shortcut}</kbd>
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </>
  );
}

export function CompactInspector({ section }: { section?: Section }) {
  const { t } = useLocale();
  const { dialog, open, dismiss } = usePanelDialog();
  return (
    <>
      <button
        className="work-icon compact-inspector"
        type="button"
        aria-label={t("Inspector")}
        title={t("Inspector")}
        aria-haspopup="dialog"
        onClick={(e) => open(e.currentTarget)}
      >
        <Glyph path="M2 4h20v16H2z M14 4v16" />
      </button>
      <dialog
        ref={dialog}
        className="ui-dialog inspector-layer"
        onCancel={(e) => {
          e.preventDefault();
          dismiss();
        }}
        aria-label={t("Inspector")}
      >
        <button
          className="work-icon"
          type="button"
          aria-label={t("Back")}
          onClick={dismiss}
        >
          <Glyph path="M5 5l14 14M5 19L19 5" />
        </button>
        <ReviewOperation dismiss={dismiss} />
        <SectionInspector section={section} />
      </dialog>
    </>
  );
}

export function ReviewOperation({ dismiss }: { dismiss: () => void }) {
  const file = useOperation();
  const { t } = useLocale();
  return (
    <>
      <DialogNetworkLink navigation cancel={dismiss} />
      {file?.active && (
        <button
          type="button"
          className="refresh-button dialog-network-link"
          onClick={(event) => {
            event.currentTarget.closest("dialog")?.addEventListener(
              "close",
              () => {
                const banner = document.querySelector<HTMLElement>(
                  ".pending-banner.file-operation",
                );
                banner?.focus({ preventScroll: true });
                banner?.scrollIntoView({ block: "start" });
              },
              { once: true },
            );
            dismiss();
          }}
        >
          {t("Settings file operation")}
        </button>
      )}
    </>
  );
}
