import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { localeKey, useLocale } from "./locale";
import LocaleProvider from "./LocaleProvider";

function Example() {
  const { t, measure, changeLocale } = useLocale();
  return (
    <>
      <button onClick={() => changeLocale("ru")}>{t("Language")}</button>
      <output>{measure(1.5, "GiB")}</output>
      <label>
        {t("PPPoE password")}
        <input type="password" />
      </label>
    </>
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.clear();
  document.documentElement.lang = "en";
});

it("updates the document, text and units without remounting forms, and remembers only the locale", () => {
  const renderExample = () =>
    render(
      <LocaleProvider>
        <Example />
      </LocaleProvider>,
    );
  const { unmount } = renderExample();
  expect(screen.getByText("1.5 GiB")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("PPPoE password"), {
    target: { value: "fixture" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Language" }));
  expect(document.documentElement.lang).toBe("ru");
  expect(screen.getByText("1,5 ГиБ")).toBeInTheDocument();
  expect(screen.getByLabelText("Пароль PPPoE")).toHaveValue("fixture");
  expect(Object.entries(localStorage)).toEqual([[localeKey, "ru"]]);
  expect(sessionStorage.length).toBe(0);
  unmount();
  renderExample();
  expect(screen.getByRole("button", { name: "Язык" })).toBeVisible();
  expect(screen.getByLabelText("Пароль PPPoE")).toHaveValue("");
});

it("handles an unsupported stored value and a blocked storage write", () => {
  localStorage.setItem(localeKey, "unexpected");
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new DOMException("Storage denied", "SecurityError");
  });
  render(
    <LocaleProvider>
      <Example />
    </LocaleProvider>,
  );
  expect(document.documentElement.lang).toBe("en");
  fireEvent.click(screen.getByRole("button", { name: "Language" }));
  expect(screen.getByRole("button", { name: "Язык" })).toBeVisible();
});
