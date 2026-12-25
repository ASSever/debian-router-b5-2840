import { afterEach, expect, it, vi } from "vitest";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";
import SerialDiagnostics from "./SerialDiagnostics";
import { LocaleContext } from "./locale";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
it.each(["en", "ru"] as const)(
  "requires fresh consent and cancels in %s",
  async (locale) => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(
        Response.json({
          ports: [
            { name: "ttyS0", state: "ready" },
            { name: "ttyS1", state: "busy" },
            { name: "ttyS2", state: "inventory" },
          ],
        }),
      )
      .mockImplementationOnce(
        (_: string, req: RequestInit) =>
          new Promise((_, reject) =>
            req.signal?.addEventListener("abort", () =>
              reject(new DOMException("Aborted", "AbortError")),
            ),
          ),
      );
    vi.stubGlobal("fetch", fetch);
    render(
      <LocaleContext.Provider value={{ locale, changeLocale: vi.fn() }}>
        <SerialDiagnostics />
      </LocaleContext.Provider>,
    );
    const port = await screen.findByRole("combobox");
    expect(screen.getAllByRole("option")).toHaveLength(2);
    const run = screen.getByRole("button", {
      name: locale === "ru" ? "Проверить петлю" : "Test loopback",
    });
    expect(run).toBeDisabled();
    fireEvent.change(port, { target: { value: "ttyS0" } });
    expect(run).toBeDisabled();
    expect(fetch).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(run);
    expect(run).toBeDisabled();
    expect(JSON.parse(fetch.mock.calls[1][1].body)).toEqual({
      port: "ttyS0",
      confirmed: true,
    });
    fireEvent.click(
      screen.getByRole("button", { name: /^Cancel$|^Отменить$|^Отмена$/ }),
    );
    await screen.findByText(/cancelled|отменена/);
    expect(run).toBeDisabled();
    expect(fetch).toHaveBeenCalledTimes(2);
  },
);
