// 監査 T-10 in the command line: the highest vault-manifest seq this computer
// verified, per server and vault, in ~/.cap/manifests.json (core
// ManifestSeqStore). Each `cap` command is a new process, so without this file
// a server that serves an older copy would only be caught within one command.
// Only numbers and vault ids: nothing secret.
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ManifestSeqStore } from "@cap/core";

function readAll(file: string): Record<string, number> {
  try {
    const v = JSON.parse(readFileSync(file, "utf8")) as unknown;
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, number>) : {};
  } catch {
    return {};
  }
}

function writeAll(dir: string, file: string, all: Record<string, number>) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(all, null, 2), { mode: 0o600 });
  renameSync(tmp, file);
}

export function fileManifestSeqs(dir: string, server: string): ManifestSeqStore {
  const file = join(dir, "manifests.json");
  const key = (vaultId: string) => `${server}|${vaultId}`;
  return {
    get: (vaultId) => {
      const v = readAll(file)[key(vaultId)];
      return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null;
    },
    set: (vaultId, seq) => {
      const all = readAll(file);
      // never lowered: another `cap` running at the same time may have seen a later one
      all[key(vaultId)] = Math.max(seq, typeof all[key(vaultId)] === "number" ? all[key(vaultId)]! : 0);
      writeAll(dir, file, all);
    },
    remove: (vaultId) => {
      const all = readAll(file);
      delete all[key(vaultId)];
      writeAll(dir, file, all);
    },
  };
}
