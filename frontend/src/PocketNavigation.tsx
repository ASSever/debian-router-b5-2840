import { useState } from "react";
import { NavLink } from "react-router";
import { useLocale } from "./locale";
import { sectionAt, sections } from "./sections";
import { Glyph, SectionMenu, ReviewOperation } from "./Workbench";
import { usePanelDialog } from "./usePanelDialog";

type Section = NonNullable<ReturnType<typeof sectionAt>>;

export default function PocketNavigation({ section }: { section?: Section }) {
  const { t } = useLocale();
  const {
    dialog: menuDialog,
    dismiss: menuDismiss,
    active: menuActive,
    open: menuOpen,
  } = usePanelDialog();
  const {
    dialog: openedDialog,
    dismiss: openedDismiss,
    active: openedActive,
    open: openedOpen,
  } = usePanelDialog();
  const [visited, setVisited] = useState<Section[]>([]);
  if (section && !visited.some((s) => s.path === section.path))
    setVisited([...visited, section]);
  return (
    <nav className="pocket-bar" aria-label={t("Quick access")}>
      <NavLink to={sections.overview.path} end>
        <Glyph path="M3 4h18v13H3z M9 21h6m-3-4v4 M7 12l3-3 3 2 4-4" />
        {t("Overview")}
      </NavLink>
      <NavLink to={sections.devices.path}>
        <Glyph path="M3 5h12v10H3z M9 15v4M5 19h8 M17 8h5v12h-5z" />
        {t("Devices")}
      </NavLink>
      <button
        type="button"
        aria-haspopup="dialog"
        aria-expanded={openedActive}
        onClick={(e) => openedOpen(e.currentTarget)}
      >
        <Glyph path="M3 8h13v13H3z M7 4h13v13" />
        {t("Opened")}
      </button>
      <button
        type="button"
        className="navigation-toggle"
        aria-controls="page-navigation"
        aria-haspopup="dialog"
        aria-expanded={menuActive}
        onClick={(e) => menuOpen(e.currentTarget)}
      >
        <Glyph path="M3 5h18M3 12h18M3 19h18" />
        {t("Menu")}
      </button>
      <dialog
        ref={menuDialog}
        aria-label={t("Menu")}
        className="ui-dialog pocket-sheet"
        onCancel={(e) => {
          e.preventDefault();
          menuDismiss();
        }}
      >
        <SheetTitle name="Menu" dismiss={menuDismiss} />
        <SectionMenu replace />
      </dialog>
      <dialog
        ref={openedDialog}
        aria-label={t("Open sections")}
        className="ui-dialog pocket-sheet"
        onCancel={(e) => {
          e.preventDefault();
          openedDismiss();
        }}
      >
        <SheetTitle name="Open sections" dismiss={openedDismiss} />
        <div className="work-group">
          {visited.map((item) => (
            <NavLink replace end key={item.path} to={item.path}>
              {t(item.title)}
            </NavLink>
          ))}
        </div>
      </dialog>
    </nav>
  );
}

function SheetTitle({ name, dismiss }: { name: string; dismiss: () => void }) {
  const { t } = useLocale();
  return (
    <>
      <div className="work-dialog-title">
        <h2>{t(name)}</h2>
        <button type="button" className="refresh-button" onClick={dismiss}>
          {t("Back")}
        </button>
      </div>
      <ReviewOperation dismiss={dismiss} />
    </>
  );
}
