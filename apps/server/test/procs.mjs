// Process helpers for the tests that start `wrangler dev`.
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * The pids to end for `roots`: each root and its real descendants, children first.
 * Windows keeps a dead parent's number in ParentProcessId and hands that number out again, so a
 * process whose parent has gone (Windows Terminal, Explorer, Chrome) can look like a child of ours.
 * `taskkill /T` follows the number alone; here a child must also be no older than its parent.
 * @param {{pid:number,ppid:number,born:number}[]} table @param {number[]} roots
 */
export function treeOf(table, roots) {
  const byPid = new Map(table.map((p) => [p.pid, p]));
  const out = [];
  const seen = new Set();
  const walk = (p) => {
    if (seen.has(p.pid)) return;
    seen.add(p.pid);
    for (const c of table) if (c.ppid === p.pid && c.pid !== p.pid && c.born >= p.born) walk(c);
    out.push(p.pid);
  };
  for (const r of roots) if (byPid.has(r)) walk(byPid.get(r));
  return out;
}

function processTable() {
  const out = execFileSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command",
      "Get-CimInstance Win32_Process | Where-Object CreationDate | ForEach-Object { \"$($_.ProcessId) $($_.ParentProcessId) $($_.CreationDate.ToFileTimeUtc())\" }"],
    { encoding: "utf8", windowsHide: true, timeout: 60_000, stdio: ["ignore", "pipe", "ignore"] },
  );
  // ms is enough, and keeps the FILETIME inside a safe integer
  return out.trim().split(/\r?\n/).map((l) => l.split(" ")).map(([pid, ppid, t]) => ({ pid: +pid, ppid: +ppid, born: Number(BigInt(t) / 10000n) }));
}

/** Ends the given child processes and everything they started, and nothing else. @param {import("node:child_process").ChildProcess[]} children */
export function killTrees(children) {
  // a child that has already exited gave its number back: never kill by that number
  const live = children.filter((c) => c.pid && c.exitCode === null && c.signalCode === null);
  if (!live.length) return;
  if (process.platform === "win32") {
    try {
      for (const pid of treeOf(processTable(), live.map((c) => c.pid))) {
        try {
          process.kill(pid);
        } catch {} // already gone
      }
    } catch (e) {
      console.warn(`killTrees: could not list processes, ending only the direct children (${e})`);
    }
  }
  for (const c of live) c.kill("SIGTERM");
}

const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === "EPERM";
  }
};

/**
 * One run at a time on this machine: a run starts eleven `wrangler dev`, and two runs at once filled
 * all 16 GB (2026-12-24 20:24). A second run waits here until the first is done.
 * @returns {Promise<() => void>} release
 */
export async function oneRunAtATime(file = join(tmpdir(), "cap-server-test.lock"), poll = 2000, stale = 10 * 60_000) {
  for (let told = false; ; ) {
    try {
      writeFileSync(file, String(process.pid), { flag: "wx" });
      break;
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
    }
    try {
      const pid = Number(readFileSync(file, "utf8"));
      const age = Date.now() - statSync(file).mtimeMs;
      // the holder touches the file while it runs; an empty file is one being written just now
      if (pid ? !alive(pid) || age > stale : age > 10_000) {
        rmSync(file, { force: true });
        continue;
      }
      if (!told) console.log(`another test run (pid ${pid}) is using this machine: waiting for it to finish`);
      told = true;
    } catch {
      continue; // released between the two calls
    }
    await new Promise((r) => setTimeout(r, poll));
  }
  const beat = setInterval(() => {
    try {
      utimesSync(file, new Date(), new Date());
    } catch {}
  }, 15_000);
  beat.unref();
  return () => {
    clearInterval(beat);
    try {
      if (Number(readFileSync(file, "utf8")) === process.pid) rmSync(file, { force: true });
    } catch {}
  };
}
