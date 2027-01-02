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
    autoUpdate: "Install updates automatically",
    checkUpdate: "Check for updates now",
    updateTitle: "Update available",
    updateReady: "CAP SECURITY {version} is ready to install. It fixes problems, some of them security problems.",
    updateNow: "Restart and update",
    updateLater: "Later",
    updateTold: "CAP SECURITY {version} is available. Automatic updates are off: download it from the website.",
    updateOpen: "Open the download page",
    updateCurrent: "CAP SECURITY is up to date.",
    updateFailed: "The update could not be checked: {error}",
    updateDeb: "CAP SECURITY {version} was downloaded. Install it in the window that opens (your password is asked).",
  },
  ja: {
    open: "CAP SECURITY を開く",
    lock: "いますぐロック",
    login: "パソコンにサインインしたら起動する",
    shortcut: "開くショートカット：{key}",
    quit: "CAP SECURITY を終了",
    tip: "CAP SECURITY",
    autoUpdate: "更新を自動で入れる",
    checkUpdate: "いますぐ更新を確かめる",
    updateTitle: "更新があります",
    updateReady: "CAP SECURITY {version} を入れる準備ができました。不具合（安全にかかわるものを含む）を直した版です。",
    updateNow: "再起動して更新",
    updateLater: "あとで",
    updateTold: "CAP SECURITY {version} が出ています。自動の更新は止めてあるので、サイトから入れてください。",
    updateOpen: "ダウンロードのページを開く",
    updateCurrent: "CAP SECURITY は最新です。",
    updateFailed: "更新を確かめられませんでした：{error}",
    updateDeb: "CAP SECURITY {version} をダウンロードしました。開いた画面で入れてください（パスワードを聞かれます）。",
  },
  ru: {
    open: "Открыть CAP SECURITY",
    lock: "Заблокировать сейчас",
    login: "Запускать при входе в систему на этом компьютере",
    shortcut: "Сочетание клавиш для открытия: {key}",
    quit: "Выйти из CAP SECURITY",
    tip: "CAP SECURITY",
    autoUpdate: "Устанавливать обновления автоматически",
    checkUpdate: "Проверить обновления сейчас",
    updateTitle: "Доступно обновление",
    updateReady: "CAP SECURITY {version} готова к установке. В ней исправлены ошибки, в том числе ошибки безопасности.",
    updateNow: "Перезапустить и обновить",
    updateLater: "Позже",
    updateTold: "Доступна CAP SECURITY {version}. Автоматические обновления выключены: скачайте её с сайта.",
    updateOpen: "Открыть страницу загрузки",
    updateCurrent: "У вас последняя версия CAP SECURITY.",
    updateFailed: "Не удалось проверить обновления: {error}",
    updateDeb: "CAP SECURITY {version} загружена. Установите её в открывшемся окне (будет запрошен пароль).",
  },
  fa: {
    open: "باز کردن CAP SECURITY",
    lock: "همین حالا قفل شود",
    login: "با ورود به این رایانه اجرا شود",
    shortcut: "میان‌بر باز کردن: {key}",
    quit: "خروج از CAP SECURITY",
    tip: "CAP SECURITY",
    autoUpdate: "نصب خودکار به‌روزرسانی‌ها",
    checkUpdate: "بررسی به‌روزرسانی همین حالا",
    updateTitle: "به‌روزرسانی موجود است",
    updateReady: "CAP SECURITY {version} آمادهٔ نصب است. این نسخه مشکلاتی، از جمله مشکلات امنیتی، را رفع می‌کند.",
    updateNow: "راه‌اندازی دوباره و به‌روزرسانی",
    updateLater: "بعداً",
    updateTold: "CAP SECURITY {version} منتشر شده است. به‌روزرسانی خودکار خاموش است: آن را از وب‌سایت دریافت کنید.",
    updateOpen: "باز کردن صفحهٔ دریافت",
    updateCurrent: "CAP SECURITY به‌روز است.",
    updateFailed: "به‌روزرسانی بررسی نشد: {error}",
    updateDeb: "CAP SECURITY {version} دریافت شد. آن را در پنجره‌ای که باز می‌شود نصب کنید (گذرواژهٔ شما پرسیده می‌شود).",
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
