// Where the Windows installer finds its updates, and whose code-signing name an update must carry.
// These belong to whoever publishes the installer. Empty, as here: the app does not update a Windows
// installer by itself (src/updater.mjs: channel() is null); put your own values to turn it on.
export const WIN = {
  /** names the newest version and the SHA-256 of its signed installer */
  latest: "",
  /** the signed installer itself */
  setup: "",
  /** the Authenticode signer (the certificate's simple name) every update must have */
  publisher: "",
  /** the page a person is sent to when updates are only announced */
  page: "",
};
