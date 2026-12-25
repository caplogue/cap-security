// Types of procs.mjs (plain JS so that wrangler-less helpers run as they are).
import type { ChildProcess } from "node:child_process";

export function treeOf(table: { pid: number; ppid: number; born: number }[], roots: number[]): number[];
export function killTrees(children: ChildProcess[]): void;
export function oneRunAtATime(file?: string, poll?: number, stale?: number): Promise<() => void>;
