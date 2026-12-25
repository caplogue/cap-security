// #3113: the time left on a loan, as the lending screens show it (no DOM here, so it is unit-tested).

/** "12 min left" / "45 s left"; "" when the time is up. */
export function timeLeft(expiresAt: number | null, now = Date.now()): string {
  if (!expiresAt || expiresAt <= now) return "";
  const s = Math.ceil((expiresAt - now) / 1000);
  if (s < 60) return `${s} s left`;
  const m = Math.ceil(s / 60);
  if (m < 120) return `${m} min left`;
  return `${Math.floor(m / 60)} h ${m % 60} min left`;
}
