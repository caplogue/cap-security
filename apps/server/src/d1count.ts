// #3355 (点検書 P12・設計 D8): how many D1 round trips one request made and how long they took, for the request's
// log line in Workers Logs. The database is wrapped for that request only (c.env of its own); what is sent to D1 and
// what comes back are unchanged. Counts and ms only: never a query, a value or a row.

type Counter = { n: number; ms: number };

const TIMED = new Set(["run", "all", "first", "raw"]);

async function timed<T>(f: () => Promise<T>, k: Counter): Promise<T> {
  const t0 = Date.now();
  k.n++;
  try {
    return await f();
  } finally {
    k.ms += Date.now() - t0;
  }
}

/** The database as one request sees it, and what it has done so far. batch() and exec() are one round trip each. */
export function countD1(db: D1Database): { db: D1Database; counter: Counter } {
  const k: Counter = { n: 0, ms: 0 };
  // statements made here keep the unwrapped one inside, so a batch sends the real statements
  const raw = new WeakMap<object, D1PreparedStatement>();
  const keep = (wrapped: D1PreparedStatement, real: D1PreparedStatement) => (raw.set(wrapped, real), wrapped);
  const wrapReal = (real: D1PreparedStatement): D1PreparedStatement => {
    const w = new Proxy(real, {
      get(t, p, r) {
        const v = Reflect.get(t, p, r);
        if (typeof v !== "function") return v;
        if (p === "bind") return (...a: unknown[]) => wrapReal((v as (...x: unknown[]) => D1PreparedStatement).apply(t, a));
        if (typeof p === "string" && TIMED.has(p)) return (...a: unknown[]) => timed(() => (v as (...x: unknown[]) => Promise<unknown>).apply(t, a), k);
        return v.bind(t);
      },
    });
    return keep(w, real);
  };
  const wrapped = new Proxy(db, {
    get(t, p, r) {
      const v = Reflect.get(t, p, r);
      if (typeof v !== "function") return v;
      if (p === "prepare") return (q: string) => wrapReal(t.prepare(q));
      if (p === "batch") return (sts: D1PreparedStatement[]) => timed(() => t.batch(sts.map((s) => raw.get(s) ?? s)), k);
      if (p === "exec") return (q: string) => timed(() => t.exec(q), k);
      return v.bind(t);
    },
  });
  return { db: wrapped, counter: k };
}

/**
 * The request's line for Workers Logs: method, host, path (no query string), status, ms, and (#3355) where it ran
 * (colo: the data center request.cf names) and the D1 round trips with their time. Never headers, a body, an IP or an id.
 */
export function requestLogLine(method: string, url: string, status: number, ms: number, cf: unknown, d1: { n: number; ms: number } | null): string {
  const u = new URL(url);
  const colo = (cf as { colo?: unknown } | undefined)?.colo;
  return JSON.stringify({
    req: method,
    host: u.host,
    path: u.pathname.slice(0, 200),
    status,
    ms,
    ...(typeof colo === "string" && /^[A-Z]{3}$/.test(colo) ? { colo } : {}),
    ...(d1 ? { d1: d1.n, d1_ms: d1.ms } : {}),
  });
}
