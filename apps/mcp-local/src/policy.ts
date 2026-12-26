// How the local MCP treats tools that hand a secret value to the assistant, and deletes.
// One place, so a different decision changes these lines only (#4298; decided by ?984 → #4522: the customer picks one of three modes).
//
// Tools that can return a secret to the assistant:
//   reveal                        a stored password, note, or the current TOTP code
//   add_item + return_password    the password just generated for the new item
//   generate_password             a new random value that is not in the vault
/**
 * The three modes the customer chooses from (?984, #4522). Set with `cap-mcp --secrets <mode>`:
 *   "confirm"    `reveal` is listed; every reveal needs the master password on the local page (the old --allow-reveal)
 *   "clipboard"  no `reveal`; `fill` copies a value to the OS clipboard to paste — the assistant never sees it (default)
 *   "off"        no secret value leaves at all: no `reveal`, no `fill`, and `add_item` never returns the password
 * A service account is never "confirm" (no person is there to approve each reveal): it is held at "clipboard" or "off".
 */
export type SecretMode = "confirm" | "clipboard" | "off";
export const SECRET_MODES: readonly SecretMode[] = ["confirm", "clipboard", "off"];
/** The mode when nothing is set: values are not shown to the assistant until the customer turns "confirm" on. */
export const DEFAULT_SECRET_MODE: SecretMode = "clipboard";

/** Reads `--secrets <mode>` (and the older `--allow-reveal` = "confirm"). Throws on an unknown mode so a typo never widens access. */
export function secretModeFromArgs(argv: readonly string[], isService: boolean): SecretMode {
  const i = argv.indexOf("--secrets");
  let mode: SecretMode = DEFAULT_SECRET_MODE;
  if (i >= 0) {
    const v = argv[i + 1];
    if (!SECRET_MODES.includes(v as SecretMode)) throw new Error(`--secrets must be one of ${SECRET_MODES.join(", ")} (got ${v ?? "nothing"})`);
    mode = v as SecretMode;
  } else if (argv.includes("--allow-reveal")) mode = "confirm";
  return effectiveMode(mode, isService);
}
/** A service account cannot be "confirm". */
export function effectiveMode(mode: SecretMode, isService: boolean): SecretMode {
  return isService && mode === "confirm" ? "clipboard" : mode;
}

export const SECRET_POLICY = {
  /**
   * `reveal` for a person signed in with `cap login`:
   *   "opt-in"  off unless cap-mcp was started with --allow-reveal (the tool is not even listed);
   *             when on, every reveal still needs the master password on the local page
   *   "on"      always listed (the behaviour before #4298)
   *   "off"     never
   */
  revealPerson: "opt-in" as "opt-in" | "on" | "off",
  /** `reveal` with a service account token (no person is there to approve each one). */
  revealService: false,
  /** `add_item` returns the generated password (return_password: true) only where `reveal` is allowed. */
  returnPasswordNeedsReveal: true,
  /** `generate_password` stays: the value was never in the vault. */
  generatePassword: true,
  /** Which MCP is put in public directories and connector lists: the remote one only (it cannot reach a secret). */
  directoryListing: "remote" as "remote" | "remote+local",
} as const;

export const DELETE_POLICY = {
  /** `delete_item` moves the item to the trash (restorable for 30 days in the app); it never deletes for good. */
  toTrash: true,
  /** With a service account token a delete still waits for a person on the local page (other writes do not). */
  serviceNeedsConfirm: true,
} as const;

/** Whether this process lists the `reveal` tool at all. */
export function revealListed(mode: SecretMode): boolean {
  if (mode === "off" || SECRET_POLICY.revealPerson === "off") return false;
  return SECRET_POLICY.revealPerson === "on" || (SECRET_POLICY.revealPerson === "opt-in" && mode === "confirm");
}

/** Whether this sign-in may get a secret value back (reveal, return_password). */
export function mayReveal(mode: SecretMode, isService: boolean): boolean {
  if (isService) return SECRET_POLICY.revealService && revealListed(mode);
  return revealListed(mode);
}

/** Whether `generate_password` is listed: the value was never in the vault, but "off" means no value goes to the assistant at all. */
export function generateListed(mode: SecretMode): boolean {
  return SECRET_POLICY.generatePassword && mode !== "off";
}

/** Whether `fill` (copy to the clipboard) is listed. Only "off" removes it. */
export function fillListed(mode: SecretMode): boolean {
  return mode !== "off";
}
