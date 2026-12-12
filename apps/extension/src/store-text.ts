// Store and browser texts per language, written to _locales/<lang>/messages.json by
// scripts/build.mjs. Translate only the approved English: no new claims, no links
// (the Chrome Web Store rejected 0.8.0 once for "spam and placement").

export const DEFAULT_LOCALE = "en";

export const STORE_TEXT = {
  en: {
    appName: "CAP SECURITY",
    appDesc: "Fills and saves your logins and passkeys from your own CAP SECURITY vault, on the site each login belongs to.",
    fillLogin: "Fill the login for this site",
  },
  ja: {
    appName: "CAP SECURITY",
    appDesc: "あなたの CAP SECURITY の保管庫から、ログイン情報とパスキーを、それぞれのログインのサイトで入力・保存します。",
    fillLogin: "このサイトのログインを入力",
  },
  ru: {
    appName: "CAP SECURITY",
    appDesc: "Заполняет и сохраняет логины и ключи доступа из вашего хранилища CAP SECURITY на сайте, к которому относится каждый логин.",
    fillLogin: "Заполнить логин для этого сайта",
  },
  fa: {
    appName: "CAP SECURITY",
    appDesc: "ورودها و کلیدهای عبور شما را از گاوصندوق CAP SECURITY خودتان، در همان سایتی که هر ورود به آن تعلق دارد، پر و ذخیره می‌کند.",
    fillLogin: "پر کردن ورود برای این سایت",
  },
} as const;

export type StoreLang = keyof typeof STORE_TEXT;

/** messages.json for one language (Chrome and Firefox read the same file). */
export function messagesOf(lang: StoreLang): Record<string, { message: string }> {
  const t = STORE_TEXT[lang];
  return {
    appName: { message: t.appName },
    appDesc: { message: t.appDesc },
    fillLogin: { message: t.fillLogin },
  };
}
