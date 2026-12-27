import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ConfigurationFiles from "./ConfigurationFiles";
import { LocaleContext } from "./locale";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function select(content = "{}", name = "example.json") {
  const file = new File([content], name);
  fireEvent.change(document.querySelector("input[type=file]")!, {
    target: { files: [file] },
  });
  return file;
}
function click(name = "Check file") {
  fireEvent.click(screen.getByRole("button", { name }));
}
function plan(id = "a") {
  return {
    mode: "preview",
    expires_at: new Date(Date.now() + 110000).toISOString(),
    receipt: "p1.1234567890." + id.repeat(64),
    deletions: 0,
    rows: [],
  };
}
function preview() {
  const p = plan();
  return Response.json(p, { headers: { ETag: JSON.stringify(p.receipt) } });
}

it("clears the previous comparison and ignores a late body after replacement or unmount", async () => {
  let release!: (v: unknown) => void;
  let entered!: () => void;
  const slow = new Promise<unknown>((resolve) => {
    release = resolve;
  });
  const started = new Promise<void>((resolve) => {
    entered = resolve;
  });
  const request = vi
    .fn(async (...args: [string, RequestInit]) => {
      expect(args).toHaveLength(2);
      return preview();
    })
    .mockImplementationOnce(async () => {
      const r = preview();
      r.json = () => {
        entered();
        return slow;
      };
      return r;
    });
  vi.stubGlobal("fetch", request);
  const { unmount } = render(<ConfigurationFiles />);
  expect(screen.getByText("Check file")).toBeDisabled();
  select();
  click();
  await started;
  click();
  expect(request).toHaveBeenCalledTimes(1);
  const second = select("schema: 1", "example.yaml");
  expect(request.mock.calls[0][1].signal?.aborted).toBe(true);
  click();
  const done = await screen.findByText("No differences found.");
  // Rendering the status and focusing the result are separate React phases.
  await waitFor(() => expect(done.closest(".settings-result")).toHaveFocus());
  await act(async () => release({ mode: "obsolete" }));
  expect(done).toBeVisible();
  const [path, opts] = request.mock.calls[1];
  expect(path).toBe("/api/config/compare");
  expect(opts.method).toBe("POST");
  expect(new TextDecoder().decode(opts.body as ArrayBuffer)).toBe(
    await second.text(),
  );
  expect(new Headers(opts.headers).get("Content-Type")).toBe(
    "application/yaml",
  );
  expect(new Headers(opts.headers).has("If-Match")).toBe(false);
  expect(document.body.textContent).not.toContain(plan().receipt);
  select("same name", "example.yaml");
  expect(done).not.toBeInTheDocument();
  click();
  await waitFor(() => expect(request).toHaveBeenCalledTimes(3));
  expect(new Headers(request.mock.calls[2][1].headers).has("If-Match")).toBe(
    false,
  );
  unmount();
  expect(request.mock.calls[2][1].signal?.aborted).toBe(true);
});

it("shows a replacement on 412, groups by owner and removes the receipt on clear", async () => {
  const next = {
    ...plan("b"),
    deletions: 1,
    rows: [
      {
        number: 1,
        action: "delete",
        path: "sections.devices.items[lab]",
        owner: "devices",
        before: { name: "<b>test</b>" },
        risk: ["removal"],
        restart: [],
        requires: [],
        check: "profiles",
      },
    ],
  };
  const request = vi
    .fn(async (...args: [string, RequestInit]) => {
      expect(args).toHaveLength(2);
      return preview();
    })
    .mockImplementationOnce(async () => preview())
    .mockImplementationOnce(async () =>
      Response.json({ error: "preview_stale", preview: next }, { status: 412 }),
    );
  vi.stubGlobal("fetch", request);
  render(<ConfigurationFiles />);
  select();
  click();
  await screen.findByText("No differences found.");
  click("Recheck comparison");
  expect(await screen.findByRole("alert")).toHaveTextContent(/out of date/);
  expect(new Headers(request.mock.calls[1][1].headers).get("If-Match")).toBe(
    JSON.stringify(plan().receipt),
  );
  expect(screen.getByText(/Deletions · 1/)).toBeVisible();
  expect(screen.getByText("Devices · 1")).toBeVisible();
  expect(screen.getByText(/<b>test<\/b>/)).toBeVisible();
  expect(document.querySelector(".settings-result b")).toBeNull();
  click("Clear file");
  expect(screen.getByText("Choose settings file")).toHaveFocus();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByText(/Apply/)).toBeNull();
});

it("reports source positions, lets the user correct the same name and translates in place", async () => {
  const request = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json(
        {
          issues: [
            {
              path: "schema",
              line: 2,
              column: 9,
              fix: "Выберите схему 1.",
              fix_en: "Select version 1.",
            },
          ],
          truncated: true,
        },
        { status: 422 },
      ),
    )
    .mockResolvedValueOnce(preview());
  vi.stubGlobal("fetch", request);
  const ui = (locale: "en" | "ru") => (
    <LocaleContext.Provider value={{ locale, changeLocale: vi.fn() }}>
      <ConfigurationFiles />
    </LocaleContext.Provider>
  );
  const { rerender } = render(ui("en"));
  select("schema: 9", "example.yaml");
  click();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Line 2, column 9 · schema · Select version 1.",
  );
  rerender(ui("ru"));
  expect(screen.getByRole("alert")).toHaveTextContent("Строка 2, столбец 9");
  expect(screen.getByRole("alert")).toHaveTextContent(
    "Показаны только первые ошибки",
  );
  select("schema: 1", "example.yaml");
  expect(screen.queryByRole("alert")).toBeNull();
  click("Проверить файл");
  expect(await screen.findByText("Различий нет.")).toBeVisible();
  fireEvent(window, new Event("pagehide"));
  expect(screen.getByText("Проверить файл")).toBeDisabled();
  expect(request).toHaveBeenCalledTimes(2);
});

it("rejects archives, empty input and oversize files before contacting the router", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  render(<ConfigurationFiles />);
  for (const [name, data] of [
    ["a.json", "PK\u0003\u0004"],
    ["a.zip", "archive"],
    ["a.yaml", "age-encryption.org/v1"],
    ["a.json", ""],
    ["a.yml", "x".repeat(2 * 1024 * 1024 + 1)],
  ]) {
    select(data, name);
    click();
    expect(await screen.findByRole("alert")).toBeVisible();
  }
  expect(fetch).not.toHaveBeenCalled();
});

it("keeps the selection for manual retry and discards malformed plans", async () => {
  const request = vi
    .fn()
    .mockRejectedValueOnce(Error("private-marker"))
    .mockResolvedValueOnce(new Response(null, { status: 409 }))
    .mockResolvedValueOnce(
      Response.json({ ...plan(), rows: [{ action: "invalid" }] }),
    )
    .mockResolvedValueOnce(preview());
  vi.stubGlobal("fetch", request);
  render(<ConfigurationFiles />);
  select();
  for (const pattern of [/connection/, /busy/, /connection/]) {
    click();
    expect(await screen.findByRole("alert")).toHaveTextContent(pattern);
    expect(document.body.textContent).not.toContain("private-marker");
  }
  click();
  expect(await screen.findByText("No differences found.")).toBeVisible();
  expect(request).toHaveBeenCalledTimes(4);
});
