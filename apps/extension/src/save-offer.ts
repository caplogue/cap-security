// #2175: "save this login?" after a sign-in form is sent.
//
// inline.ts reports a trusted submit of a sign-in form (username and password
// of the frame's visible login fields). The background keeps it in memory for
// that tab only (never in storage), puts "+" on the toolbar button and shows
// the question at the top of the popup. Nothing is saved without a click on
// "Save" there: a page can neither save nor read anything through this.
//
// Pure functions here (tested in test/save-offer.test.ts); the browser calls
// stay in background.ts.
import { itemKind } from "@cap/core";
import { originOf, siteKey, siteMatches, matchModeOf } from "./site.ts";

/** How long a reported sign-in waits for an answer (the popup opened later than this asks nothing). */
export const SAVE_OFFER_TTL_MS = 5 * 60_000;

export interface PendingSave {
  /** the origin of the frame that sent the form (as the browser reported it) */
  origin: string;
  username: string;
  password: string;
  at: number;
}

interface Body {
  url?: unknown;
  username?: unknown;
  password?: unknown;
  match?: unknown;
  [k: string]: unknown;
}
interface Item {
  body?: Body | null;
  deleted?: boolean;
}

const norm = (s: unknown) => (typeof s === "string" ? s.trim().toLowerCase() : "");

/**
 * The saved login this sign-in belongs to: same site (by the item's match mode)
 * and same username (case and spaces ignored). An item without a username
 * matches a sign-in without one only.
 */
export function existingLogin<T extends Item>(items: Iterable<T>, p: Pick<PendingSave, "origin" | "username">): T | null {
  for (const it of items) {
    const b = it.body;
    if (!b || it.deleted || itemKind(b as never) !== "login") continue;
    if (typeof b.url !== "string" || !siteMatches(b.url, p.origin, matchModeOf(b as never))) continue;
    if (norm(b.username) === norm(p.username)) return it;
  }
  return null;
}

export type SaveVerdict = { ask: false } | { ask: true; update: boolean };

/**
 * Whether to ask: not when the same login with the same password is saved
 * already, not for a site the person said "never" for, not once it is stale.
 */
export function saveVerdict<T extends Item>(items: Iterable<T>, p: PendingSave, never: readonly string[], now: number): SaveVerdict {
  if (now - p.at > SAVE_OFFER_TTL_MS || now < p.at - 60_000) return { ask: false };
  const site = siteKey(p.origin);
  if (!site || never.includes(site)) return { ask: false };
  const it = existingLogin(items, p);
  if (!it) return { ask: true, update: false };
  return it.body!.password === p.password ? { ask: false } : { ask: true, update: true };
}

/** A sign-in report from a frame, checked: an https (or this machine's) origin and a password. */
export function pendingFrom(frameUrl: string, username: string, password: string, now: number): PendingSave | null {
  const origin = originOf(frameUrl);
  if (!origin || !password) return null;
  return { origin, username: username.trim(), password, at: now };
}

/** Adds a site to the "never" list (no duplicates, the newest 500 kept). */
export function addNever(list: readonly string[], origin: string): string[] {
  const s = siteKey(origin);
  if (!s) return [...list];
  return [...list.filter((x) => x !== s), s].slice(-500);
}
