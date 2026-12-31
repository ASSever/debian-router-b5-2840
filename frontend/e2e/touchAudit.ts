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
    const pane = modal
      ? null
      : wrapper.closest<HTMLElement>(
          ":is([data-desk],[data-pocket]) > :is(.main-content, .work-menu, .work-inspector), [data-desk] .open-sections",
        );
    return [{ wrapper, rect, kind, pane }];
  });
  let covered = 0,
    overlaps = 0;
  const small: string[] = [];
  const collisions: string[] = [];
  for (const [i, { rect: r, kind, wrapper, pane }] of boxes.entries()) {
    if (Math.min(r.width, r.height) < 43.99)
      small.push(kind + "_" + Math.floor(r.width) + "x" + Math.floor(r.height));
    // Hit the pixel containing the centre. Rounding 799.5 up in an 800px
    // viewport would query a point outside the page and report a false cover.
    let y = Math.floor(r.top + r.height / 2);
    let x = Math.floor(r.left + r.width / 2);
    // Off-screen rows in a scroll pane may project onto the toolbar or footer.
    // Bring their centres into view, prove they can be hit and undo the scroll.
    const clip = pane?.getBoundingClientRect();
    const previous = pane?.scrollTop ?? 0;
    const left = pane?.scrollLeft ?? 0;
    if (pane && clip && (x < clip.left || x >= clip.right)) {
      pane.scrollLeft += x - clip.left - clip.width / 2;
      const moved = wrapper.getBoundingClientRect();
      x = Math.floor(moved.left + moved.width / 2);
    }
    if (pane && clip && (y < clip.top || y >= clip.bottom)) {
      pane.scrollTop += y - clip.top - clip.height / 2;
      const moved = wrapper.getBoundingClientRect();
      y = Math.floor(moved.top + moved.height / 2);
    }
    if (
      pane ||
      (x >= 0 && y >= 0 && x < root.clientWidth && y < root.clientHeight)
    ) {
      const top = document.elementFromPoint(x, y);
      if (pane && pane.scrollTop !== previous) pane.scrollTop = previous;
      if (pane && pane.scrollLeft !== left) pane.scrollLeft = left;
      if (!wrapper.contains(top)) {
        covered++;
        collisions.push(`${kind}@${x},${y}-under-${top?.localName ?? "none"}`);
      }
    }
    for (const other of boxes.slice(i + 1)) {
      const t = other.rect;
      // Different panes may overlap only where both controls are painted.
      const otherClip =
        pane !== other.pane ? other.pane?.getBoundingClientRect() : undefined;
      const ownClip = pane !== other.pane ? clip : undefined;
      if (
        Math.min(
          r.right,
          t.right,
          ownClip?.right ?? Infinity,
          otherClip?.right ?? Infinity,
        ) -
          Math.max(
            r.left,
            t.left,
            ownClip?.left ?? -Infinity,
            otherClip?.left ?? -Infinity,
          ) >
          0.5 &&
        Math.min(
          r.bottom,
          t.bottom,
          ownClip?.bottom ?? Infinity,
          otherClip?.bottom ?? Infinity,
        ) -
          Math.max(
            r.top,
            t.top,
            ownClip?.top ?? -Infinity,
            otherClip?.top ?? -Infinity,
          ) >
          0.5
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
