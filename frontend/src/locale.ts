import { createContext, useContext } from "react";
import { russian } from "./messages";

export type Locale = "en" | "ru";
export type Message =
  | string
  | {
      text: string;
      values: Readonly<Record<string, string | number>>;
    };
export type Translate = (
  text: string,
  values?: Readonly<Record<string, string | number>>,
) => string;

export const localeKey = "debian-router.locale";

const languages = { en: "en-US", ru: "ru-RU" };
const numbers = {
  en: new Intl.NumberFormat(languages.en, { maximumFractionDigits: 1 }),
  ru: new Intl.NumberFormat(languages.ru, { maximumFractionDigits: 1 }),
};

function translate(
  locale: Locale,
  text: string,
  values: Readonly<Record<string, string | number>> = {},
): string {
  const message =
    locale === "ru" && Object.hasOwn(russian, text) ? russian[text] : text;
  return message.replace(/\{(\w+)\}/g, (token, key: string) =>
    Object.hasOwn(values, key) ? String(values[key]) : token,
  );
}

export function knownMessage(error: unknown, fallback: string): string {
  return error instanceof Error && Object.hasOwn(russian, error.message)
    ? error.message
    : fallback;
}

type LocaleSettings = {
  locale: Locale;
  changeLocale: (locale: Locale) => void;
};

export const LocaleContext = createContext<LocaleSettings>({
  locale: "en",
  changeLocale: () => undefined,
});

export function useLocale() {
  const { locale, changeLocale } = useContext(LocaleContext);
  const language = languages[locale];
  const t: Translate = (text, values) => translate(locale, text, values);
  const message = (value: Message) =>
    typeof value === "string" ? t(value) : t(value.text, value.values);
  const number = numbers[locale].format;
  const measure = (value: number | null, unit: string) =>
    value === null ? t("Unavailable") : `${number(value)} ${t(unit)}`;
  return { locale, language, changeLocale, t, message, number, measure };
}
