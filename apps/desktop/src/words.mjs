// The few words the app itself shows outside the vault page (tray menu, tooltips), in the
// languages the vault has. Kept apart from Electron so the test can check every language is complete.

export const SHORTCUT = "CommandOrControl+Alt+K";

const WORDS = {
  en: {
    open: "Open CAP SECURITY",
    lock: "Lock now",
    login: "Start when I sign in to this computer",
    shortcut: "Shortcut to open: {key}",
    quit: "Quit CAP SECURITY",
    tip: "CAP SECURITY",
  },
  ja: {
    open: "CAP SECURITY を開く",
    lock: "いますぐロック",
    login: "パソコンにサインインしたら起動する",
    shortcut: "開くショートカット：{key}",
    quit: "CAP SECURITY を終了",
    tip: "CAP SECURITY",
  },
  ru: {
    open: "Открыть CAP SECURITY",
    lock: "Заблокировать сейчас",
    login: "Запускать при входе в систему на этом компьютере",
    shortcut: "Сочетание клавиш для открытия: {key}",
    quit: "Выйти из CAP SECURITY",
    tip: "CAP SECURITY",
  },
  fa: {
    open: "باز کردن CAP SECURITY",
    lock: "همین حالا قفل شود",
    login: "با ورود به این رایانه اجرا شود",
    shortcut: "میان‌بر باز کردن: {key}",
    quit: "خروج از CAP SECURITY",
    tip: "CAP SECURITY",
  },
};

export const LANGS = Object.keys(WORDS);

/** The words for a system locale such as "ja", "ja-JP" or "en-US"; English when the language is not there. */
export function wordsFor(locale) {
  const lang = String(locale || "").toLowerCase().split(/[-_]/)[0];
  return WORDS[lang] ?? WORDS.en;
}

/** How the shortcut reads on this platform: Ctrl+Alt+K, or ⌘⌥K on a Mac. */
export function shortcutLabel(platform) {
  return platform === "darwin" ? "⌘⌥K" : "Ctrl+Alt+K";
}
