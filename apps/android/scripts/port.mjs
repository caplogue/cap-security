// The port of the e2e test server on the computer; the phone reaches it as its own localhost (adb reverse).
// CAP_TEST_PORT moves it when another dev server holds 8797 (set it for copy-web.mjs --test and the test alike:
// the debug APK is built for that port).
export const TEST_PORT = Number(process.env.CAP_TEST_PORT) || 8797;
