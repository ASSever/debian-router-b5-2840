import { useEffect, useState, type ReactNode } from "react";
import { LocaleContext, localeKey, type Locale } from "./locale";

function savedLocale(): Locale {
  try {
    return window.localStorage.getItem(localeKey) === "ru" ? "ru" : "en";
  } catch {
    return "en";
  }
}

export default function LocaleProvider({ children }: { children: ReactNode }) {
  const [locale, setLocale] = useState(savedLocale);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  function changeLocale(next: Locale) {
    setLocale(next);
    try {
      window.localStorage.setItem(localeKey, next);
    } catch {
      // The current page still works with storage disabled.
    }
  }

  return (
    <LocaleContext.Provider value={{ locale, changeLocale }}>
      {children}
    </LocaleContext.Provider>
  );
}
