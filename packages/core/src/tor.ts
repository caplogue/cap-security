// Reaching the server through Tor (v0.40, `cap --tor`). Node only: the command
// line and the local MCP import it as "@cap/core/tor"; the web vault, the
// extension and the apps never do.
//
// A fetch() that opens every connection through the local Tor's SOCKS5 port
// and lets Tor resolve the name (socks5h: the server's name, .onion or not,
// never reaches the local DNS). There is no fallback: when Tor cannot be
// reached the request fails, and nothing leaves this machine outside Tor.
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { isOnionUrl } from "./client.ts";

/** Tor's own SOCKS port. Tor Browser listens on 127.0.0.1:9150 instead. */
export const DEFAULT_TOR_SOCKS = "127.0.0.1:9050";

/** Tor itself (the SOCKS port) could not be reached: nothing was sent. */
export class TorUnavailable extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TorUnavailable";
  }
}

/** Tor answered but could not open the connection to the server. */
export class TorConnectError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TorConnectError";
  }
}

export interface TorSettings {
  /** host:port of the SOCKS5 proxy */
  socks: string;
}

/**
 * Whether to go through Tor: `--tor`, CAP_TOR=1, or a .onion server (an onion
 * name must never be looked up outside Tor). CAP_TOR_SOCKS overrides the port.
 */
export function torSettings(flag: boolean, server: string | null | undefined, env: Record<string, string | undefined> = process.env): TorSettings | null {
  const on = flag || /^(1|true|yes|on)$/i.test(env.CAP_TOR ?? "") || (!!server && isOnionUrl(server));
  if (!on) return null;
  const socks = (env.CAP_TOR_SOCKS ?? "").trim() || DEFAULT_TOR_SOCKS;
  parseSocks(socks); // fail early on a bad value
  return { socks };
}

export function parseSocks(s: string): { host: string; port: number } {
  const m = /^\[?([^\]]+?)\]?:(\d{1,5})$/.exec(s.trim());
  const port = m ? Number(m[2]) : NaN;
  if (!m || !(port > 0 && port < 65536)) throw new Error(`CAP_TOR_SOCKS must be host:port (for example ${DEFAULT_TOR_SOCKS}), not "${s}"`);
  return { host: m[1]!, port };
}

const SOCKS_REPLIES: Record<number, string> = {
  0x01: "general failure",
  0x02: "not allowed by Tor's rules",
  0x03: "network unreachable",
  0x04: "host unreachable",
  0x05: "connection refused",
  0x06: "timed out",
  0x07: "command not supported",
  0x08: "address type not supported",
  0xf0: "onion service not found",
  0xf1: "onion service descriptor is invalid",
  0xf2: "onion service introduction failed",
  0xf3: "onion service rendezvous failed",
  0xf4: "onion service needs client authorization",
  0xf5: "onion service client authorization is wrong",
  0xf6: "bad onion address",
  0xf7: "onion service introduction timed out",
};

const hint = (_socks: string) =>
  `Start Tor, or open Tor Browser and set CAP_TOR_SOCKS=127.0.0.1:9150. Nothing was sent outside Tor.`;

/**
 * Opens a TCP stream to host:port through the SOCKS5 proxy. The host is always
 * sent as a name (ATYP 3), so Tor resolves it.
 */
export function socksConnect(socks: string, host: string, port: number, timeoutMs = 120_000): Promise<Socket> {
  const proxy = parseSocks(socks);
  const name = Buffer.from(host.replace(/^\[|\]$/g, ""), "utf8");
  if (name.length === 0 || name.length > 255) return Promise.reject(new TorConnectError(`host name too long for SOCKS: ${host}`));
  return new Promise((resolve, reject) => {
    const sock = netConnect({ host: proxy.host, port: proxy.port });
    let stage: "greeting" | "connect" | "done" = "greeting";
    let buf = Buffer.alloc(0);
    let connected = false;
    const fail = (e: Error) => {
      if (stage === "done") return;
      stage = "done";
      clearTimeout(timer);
      sock.destroy();
      reject(e);
    };
    const timer = setTimeout(() => fail(new TorConnectError(`Tor did not open a connection to ${host} within ${Math.round(timeoutMs / 1000)} s`)), timeoutMs);
    sock.on("connect", () => {
      connected = true;
      sock.write(Buffer.from([0x05, 0x01, 0x00])); // SOCKS5, one method: no authentication
    });
    sock.on("error", (e: NodeJS.ErrnoException) =>
      fail(connected ? new TorConnectError(`connection through Tor failed: ${e.code ?? e.message}`) : new TorUnavailable(`cannot reach Tor at ${socks} (${e.code ?? e.message}). ${hint(socks)}`)),
    );
    sock.on("close", () => fail(connected ? new TorConnectError("Tor closed the connection") : new TorUnavailable(`cannot reach Tor at ${socks}. ${hint(socks)}`)));
    const onData = (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (stage === "greeting") {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) return fail(new TorUnavailable(`${socks} is not a Tor SOCKS5 port without a password. ${hint(socks)}`));
        buf = buf.subarray(2);
        stage = "connect";
        const req = Buffer.alloc(7 + name.length);
        req.set([0x05, 0x01, 0x00, 0x03, name.length], 0);
        name.copy(req, 5);
        req.writeUInt16BE(port, 5 + name.length);
        sock.write(req);
      }
      if (stage === "connect") {
        if (buf.length < 5) return;
        if (buf[0] !== 0x05) return fail(new TorUnavailable(`${socks} did not answer as SOCKS5. ${hint(socks)}`));
        if (buf[1] !== 0x00) return fail(new TorConnectError(`Tor could not reach ${host}: ${SOCKS_REPLIES[buf[1]!] ?? `SOCKS error ${buf[1]}`}`));
        const addrLen = buf[3] === 0x01 ? 4 : buf[3] === 0x04 ? 16 : buf[3] === 0x03 ? 1 + buf[4]! : -1;
        if (addrLen < 0) return fail(new TorConnectError("bad SOCKS reply"));
        const total = 4 + addrLen + 2;
        if (buf.length < total) return;
        stage = "done";
        clearTimeout(timer);
        sock.off("data", onData);
        sock.removeAllListeners("error");
        sock.removeAllListeners("close");
        const rest = buf.subarray(total);
        if (rest.length) sock.unshift(rest);
        resolve(sock);
      }
    };
    sock.on("data", onData);
  });
}

const NULL_BODY = new Set([101, 103, 204, 205, 304]);

/**
 * A fetch() that goes only through Tor. HTTP/1.1, no redirects followed (the
 * client does not use them), TLS checked as usual for https.
 */
export function torFetch(settings: TorSettings): typeof fetch {
  parseSocks(settings.socks);
  const f = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const r = new Request(input, init);
    const url = new URL(r.url);
    if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error(`unsupported URL for Tor: ${url.protocol}`);
    const tls = url.protocol === "https:";
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const port = Number(url.port) || (tls ? 443 : 80);
    const body = r.body ? Buffer.from(await r.arrayBuffer()) : null;
    const headers: Record<string, string> = {};
    r.headers.forEach((v, k) => (headers[k] = v));
    if (body) headers["content-length"] = String(body.length);
    headers["host"] = url.host; // without the default port, as fetch sends it
    r.signal.throwIfAborted();
    return new Promise<Response>((resolve, reject) => {
      const req = (tls ? httpsRequest : httpRequest)({
        method: r.method,
        host,
        port,
        path: url.pathname + url.search,
        headers,
        signal: r.signal,
        createConnection: ((_opts: unknown, cb: (err: Error | null, s?: Socket) => void) => {
          socksConnect(settings.socks, host, port).then(
            (s) => cb(null, tls ? tlsConnect({ socket: s, servername: host, ALPNProtocols: ["http/1.1"] }) : s),
            (e: Error) => cb(e),
          );
          return undefined;
        }) as never,
      });
      req.on("error", reject);
      req.on("response", (res: IncomingMessage) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("error", reject);
        res.on("end", () => {
          const h = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (v === undefined) continue;
            for (const one of Array.isArray(v) ? v : [v]) h.append(k, one);
          }
          const status = res.statusCode ?? 502;
          resolve(new Response(NULL_BODY.has(status) ? null : Buffer.concat(chunks), { status, statusText: res.statusMessage ?? "", headers: h }));
        });
      });
      req.end(body ?? undefined);
    });
  };
  return f as typeof fetch;
}
