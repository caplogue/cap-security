// The process helpers of the test setup: ending a server must never reach a process that is not ours.
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { killTrees, oneRunAtATime, treeOf } from "./procs.mjs";

it("leaves out an older process whose dead parent's number was handed to our child", () => {
  const table = [
    { pid: 500, ppid: 1, born: 100 }, // our wrangler, given the number of a launcher that had gone
    { pid: 36836, ppid: 500, born: 10 }, // Windows Terminal, started by that launcher
    { pid: 35600, ppid: 36836, born: 11 }, // the shell in it
    { pid: 501, ppid: 500, born: 101 },
    { pid: 502, ppid: 501, born: 101 }, // workerd
  ];
  expect(treeOf(table, [500])).toEqual([502, 501, 500]);
  expect(treeOf(table, [999])).toEqual([]);
});

it("ends a child and its grandchild, and not a process beside them", async () => {
  const idle = "setInterval(()=>{},1e3)";
  const beside = spawn(process.execPath, ["-e", idle], { stdio: "ignore" });
  const child = spawn(process.execPath, ["-e", `const c=require("child_process").spawn(process.execPath,["-e",${JSON.stringify(idle)}],{stdio:"ignore"});console.log(c.pid);${idle}`], { stdio: ["ignore", "pipe", "ignore"] });
  const grandchild = Number(await new Promise((r) => child.stdout!.once("data", (d) => r(String(d)))));
  killTrees([child]);
  await expect.poll(() => { try { process.kill(grandchild, 0); return true; } catch { return false; } }, { timeout: 5000 }).toBe(process.platform !== "win32");
  expect(beside.exitCode).toBe(null);
  beside.kill();
  try { process.kill(grandchild); } catch {}
});

it("holds the second run until the first is released, and takes over from a dead one", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cap-lock-"));
  const file = join(dir, "lock");
  const first = await oneRunAtATime(file, 20);
  let second: (() => void) | undefined;
  const wait = oneRunAtATime(file, 20).then((r) => (second = r));
  await new Promise((r) => setTimeout(r, 200));
  expect(second).toBeUndefined();
  first();
  await wait;
  second!();
  expect(existsSync(file)).toBe(false);
  const gone = spawn(process.execPath, ["-e", ""], { stdio: "ignore" });
  await new Promise((r) => gone.once("exit", r));
  writeFileSync(file, String(gone.pid));
  (await oneRunAtATime(file, 20))();
  rmSync(dir, { recursive: true, force: true });
});
