import { useLayoutEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { useLocale } from "./locale";
import { sectionAt, sections } from "./sections";
import PocketNavigation from "./PocketNavigation";
import { Glyph } from "./Workbench";

type Section = NonNullable<ReturnType<typeof sectionAt>>;
type Closing = { request: string; path: Section["path"] };

// Keep only registry entries in the authenticated shell. RouteRequests still
// owns one mounted page. No fields, query strings or client selections survive.
export default function OpenSections({
  section,
  pocket,
}: {
  section?: Section;
  pocket: boolean;
}) {
  const { t, locale } = useLocale();
  const location = useLocation();
  const navigate = useNavigate();
  const [items, setItems] = useState<Section[]>([]);
  const [closing, setClosing] = useState<Closing>();
  const strip = useRef<HTMLElement>(null);

  // The router can block, cancel or delay a close. Consume the one-time
  // request only on commit. Back/Forward must not replay a previous close.
  if (closing && location.state?.panelClose === closing.request) {
    setItems(items.filter((s) => s.path !== closing.path));
    setClosing(undefined);
  } else if (section && !items.some((s) => s.path === section.path)) {
    setItems([...items, section]);
  }

  useLayoutEffect(() => {
    if (pocket) return;
    strip.current
      ?.querySelector('[aria-current="page"]')
      ?.parentElement?.scrollIntoView({
        inline: "nearest",
        block: "nearest",
      });
  }, [pocket, section?.path, locale]);

  function close(item: Section, index: number) {
    if (item.path !== section?.path) {
      const links = strip.current?.querySelectorAll("a");
      (links?.[index + 1] ?? links?.[index - 1])?.focus();
      setItems(items.filter((s) => s.path !== item.path));
      return;
    }
    const next = items[index + 1] ?? items[index - 1] ?? sections.overview;
    const request = crypto.randomUUID();
    setClosing({ request, path: item.path });
    void navigate(next.path, {
      replace: pocket,
      state: { panelClose: request },
    });
  }

  function list(dismiss?: () => void) {
    return (
      <nav
        className="open-sections"
        aria-label={t("Open sections")}
        ref={strip}
      >
        {items.map((item, index) => {
          const active = item.path === section?.path;
          const name = t(item.title);
          return (
            <div key={item.path} className="open-section">
              <Link
                to={item.path}
                replace={pocket}
                aria-label={
                  pocket ? undefined : t("Open section {name}", { name })
                }
                aria-current={active ? "page" : undefined}
                onClick={(event) => {
                  if (
                    !active ||
                    event.ctrlKey ||
                    event.metaKey ||
                    event.shiftKey ||
                    event.altKey
                  )
                    return;
                  event.preventDefault();
                  if (dismiss) dismiss();
                  else document.querySelector<HTMLElement>("main h1")?.focus();
                }}
              >
                {name}
              </Link>
              {(!active ||
                item.path !== sections.overview.path ||
                items.length > 1) && (
                <button
                  type="button"
                  onClick={() => close(item, index)}
                  aria-label={t("Close section {name}", { name })}
                >
                  <Glyph path="M6 6l12 12M6 18L18 6" />
                </button>
              )}
            </div>
          );
        })}
      </nav>
    );
  }
  return pocket ? <PocketNavigation>{list}</PocketNavigation> : list();
}
