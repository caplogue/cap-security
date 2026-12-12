// 監査 T-33: secrets never come from a command-line value (it stays in the shell history and in the
// process list). A secret option takes no value: alone it asks on the terminal without echo, and "-"
// reads it from standard input.
import { readFileSync } from "node:fs";
import { stdin } from "node:process";

export interface SecretIo {
  /** asks on the terminal without echo (never CAP_PASSWORD) */
  askSecret(prompt: string): Promise<string>;
  /** all of standard input */
  readStdin(): string;
}

export const processIo = (askSecret: (prompt: string) => Promise<string>): SecretIo => ({
  askSecret,
  readStdin: () => readFileSync(stdin.fd, "utf8"),
});

/** One line from standard input: the last line break is not part of the secret. */
const oneValue = (text: string) => text.replace(/\r?\n$/, "");

/**
 * The value of a secret option: `--name` alone asks without echo, `--name -` reads standard input.
 * Any other value is refused (it was typed on the command line).
 */
export async function secretOption(name: string, v: string | true | undefined, io: SecretIo, prompt: string): Promise<string | undefined> {
  if (v === undefined) return undefined;
  if (v === true) return io.askSecret(prompt);
  if (v === "-") return oneValue(io.readStdin());
  throw new Error(`--${name} takes no value on the command line (shell history, process list): give --${name} alone to type it, or --${name} - to read it from standard input`);
}

/** A secret positional argument: "-" or missing reads/asks, anything else is refused. */
export async function secretArg(what: string, v: string | undefined, io: SecretIo, prompt: string): Promise<string> {
  if (v === undefined) return io.askSecret(prompt);
  if (v === "-") return oneValue(io.readStdin());
  throw new Error(`the ${what} is not taken from the command line (shell history, process list): leave it out to type it, or give - to read it from standard input`);
}
