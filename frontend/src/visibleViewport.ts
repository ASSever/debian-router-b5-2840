// The software keyboard can shrink the visible area without resizing the layout.
export function observeViewport() {
  const viewport = window.visualViewport;
  if (!viewport) return;
  const root = document.documentElement;
  const style = root.style;
  let frame = 0;
  function update() {
    const view = window.visualViewport;
    if (!view) return;
    // Do not chase the user while they pan a magnified page.
    const scaled = view.scale !== 1;
    const top = scaled ? 0 : Math.max(0, view.offsetTop);
    const height = scaled ? root.clientHeight : view.height;
    style.setProperty("--visible-top", top + "px");
    style.setProperty("--visible-height", height + "px");
    style.setProperty(
      "--covered-bottom",
      Math.max(0, root.clientHeight - top - height) + "px",
    );
    const field = document.activeElement;
    if (
      scaled ||
      !(field instanceof HTMLElement) ||
      !field.matches("input,textarea,select,dialog button")
    )
      return;
    const dialog = field.closest("dialog[open]")?.getBoundingClientRect();
    const box = field.getBoundingClientRect();
    if (
      box.top < Math.max(top, dialog?.top ?? top) + 4 ||
      box.bottom > Math.min(top + height, dialog?.bottom ?? Infinity) - 4
    ) {
      field.scrollIntoView({ block: "center", inline: "nearest" });
    }
  }
  function schedule() {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(update);
  }
  update();
  viewport.addEventListener("resize", schedule);
  viewport.addEventListener("scroll", schedule);
  window.addEventListener("resize", schedule);
  document.addEventListener("focusin", schedule);
  return () => {
    cancelAnimationFrame(frame);
    viewport.removeEventListener("resize", schedule);
    viewport.removeEventListener("scroll", schedule);
    window.removeEventListener("resize", schedule);
    document.removeEventListener("focusin", schedule);
    for (const key of ["--visible-top", "--visible-height", "--covered-bottom"])
      style.removeProperty(key);
  };
}
