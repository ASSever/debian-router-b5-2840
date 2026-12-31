export function measureTargets() {
  const root = document.documentElement;
  const modal = document.querySelector("dialog[open]");
  const scope = modal ?? document;
  const targets = Array.from(
    scope.querySelectorAll<HTMLElement>(
      "button,a[href],select,textarea,input:not([type=hidden]),summary,[role=button]",
    ),
  );
  const boxes = targets.flatMap((target) => {
    if (
      target.matches(".skip-navigation:not(:focus)") ||
      // Closed details may expose layout boxes for inert descendants.
      target.closest("[hidden],[inert],details:not([open]) > :not(summary)") ||
      getComputedStyle(target).visibility !== "visible"
    )
      return [];
    const own = target.getBoundingClientRect();
    if (!own.width || !own.height) return [];
    const label = target.matches("input[type=checkbox],input[type=radio]")
      ? target.closest("label")
      : null;
    const wrapper =
      label && label.querySelectorAll("input,button,select,a").length === 1
        ? label
        : target;
    const rect = wrapper.getBoundingClientRect();
    const kind =
      target.localName +
      "." +
      String(target.className || target.getAttribute("type") || "plain")
        .replace(/[^a-z0-9_-]/gi, "")
        .slice(0, 30);
    return [{ wrapper, rect, kind }];
  });
  let covered = 0,
    overlaps = 0;
  const small: string[] = [];
  const collisions: string[] = [];
  for (const [i, { rect: r, kind, wrapper }] of boxes.entries()) {
    if (Math.min(r.width, r.height) < 43.99)
      small.push(kind + "_" + Math.floor(r.width) + "x" + Math.floor(r.height));
    // Hit the pixel containing the centre. Rounding 799.5 up in an 800px
    // viewport would query a point outside the page and report a false cover.
    const x = Math.floor(r.left + r.width / 2),
      y = Math.floor(r.top + r.height / 2);
    if (x >= 0 && y >= 0 && x < root.clientWidth && y < root.clientHeight) {
      const top = document.elementFromPoint(x, y);
      if (!wrapper.contains(top)) {
        covered++;
        collisions.push(`${kind}@${x},${y}-under-${top?.localName ?? "none"}`);
      }
    }
    for (const other of boxes.slice(i + 1)) {
      const t = other.rect;
      if (
        Math.min(r.right, t.right) - Math.max(r.left, t.left) > 0.5 &&
        Math.min(r.bottom, t.bottom) - Math.max(r.top, t.top) > 0.5
      ) {
        overlaps++;
        collisions.push(kind + "-" + other.kind);
      }
    }
  }
  return {
    total: boxes.length,
    small: small.length,
    overlaps,
    covered,
    excess: root.scrollWidth - root.clientWidth,
    examples: [...new Set([...small, ...collisions])].slice(0, 10),
    minWidth: Math.floor(Math.min(...boxes.map((b) => b.rect.width))),
    minHeight: Math.floor(Math.min(...boxes.map((b) => b.rect.height))),
  };
}
