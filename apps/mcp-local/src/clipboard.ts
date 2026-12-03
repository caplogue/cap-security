// OS clipboard without a shell (no PowerShell on Windows). The value goes to the
// child's stdin, never to its command line.
import { spawn } from "node:child_process";

export interface Clipboard {
  write(text: string): Promise<void>;
}

function pipe(cmd: string, args: string[], data: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: ["pipe", "ignore", "ignore"], windowsHide: true });
    p.on("error", reject);
    p.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`${cmd} exited with ${code}`))));
    p.stdin.end(data);
  });
}

export const systemClipboard: Clipboard = {
  async write(text) {
    if (process.platform === "win32") {
      // clip.exe reads UTF-16LE when the input starts with a BOM.
      const body = Buffer.from(text, "utf16le");
      return pipe("clip", [], Buffer.concat([Buffer.from([0xff, 0xfe]), body]));
    }
    const data = Buffer.from(text, "utf8");
    if (process.platform === "darwin") return pipe("pbcopy", [], data);
    const tries: [string, string[]][] = [
      ["wl-copy", []],
      ["xclip", ["-selection", "clipboard"]],
      ["xsel", ["--clipboard", "--input"]],
    ];
    let last: unknown;
    for (const [cmd, args] of tries) {
      try {
        return await pipe(cmd, args, data);
      } catch (e) {
        last = e;
      }
    }
    throw new Error(`no clipboard tool found (install wl-clipboard, xclip or xsel): ${(last as Error)?.message ?? ""}`);
  },
};
