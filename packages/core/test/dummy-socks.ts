// A tiny SOCKS5 server for the Tor tests (no authentication, CONNECT only).
// It records what each client asked for and forwards the stream to `target`.
import { createServer, connect, type AddressInfo, type Server } from "node:net";

export interface SocksAsk {
  /** 1 = IPv4, 3 = domain name (the name is resolved by the proxy), 4 = IPv6 */
  atyp: number;
  host: string;
  port: number;
}

export interface DummySocks {
  address: string;
  asks: SocksAsk[];
  close(): Promise<void>;
}

export async function startDummySocks(target: (ask: SocksAsk) => { host: string; port: number } | null): Promise<DummySocks> {
  const asks: SocksAsk[] = [];
  const open = new Set<import("node:net").Socket>();
  const server: Server = createServer((c) => {
    open.add(c);
    c.on("close", () => open.delete(c));
    let buf = Buffer.alloc(0);
    let stage = 0;
    const onData = (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (stage === 0) {
        if (buf.length < 2 || buf.length < 2 + buf[1]!) return;
        buf = buf.subarray(2 + buf[1]!);
        c.write(Buffer.from([5, 0]));
        stage = 1;
      }
      if (stage === 1) {
        if (buf.length < 5) return;
        const atyp = buf[3]!;
        const len = atyp === 1 ? 4 : atyp === 4 ? 16 : 1 + buf[4]!;
        if (buf.length < 4 + len + 2) return;
        const host = atyp === 3 ? buf.subarray(5, 5 + buf[4]!).toString() : atyp === 1 ? [...buf.subarray(4, 8)].join(".") : "ipv6";
        const port = buf.readUInt16BE(4 + len);
        const ask = { atyp, host, port };
        asks.push(ask);
        const rest = buf.subarray(4 + len + 2);
        stage = 2;
        c.off("data", onData);
        const to = target(ask);
        if (!to) {
          c.end(Buffer.from([5, 0xf0, 0, 1, 0, 0, 0, 0, 0, 0])); // onion service not found
          return;
        }
        const up = connect(to.port, to.host, () => {
          c.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
          if (rest.length) up.write(rest);
          c.pipe(up);
          up.pipe(c);
        });
        up.on("error", () => c.destroy());
        c.on("error", () => up.destroy());
      }
    };
    c.on("data", onData);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  return {
    address: `127.0.0.1:${port}`,
    asks,
    close: () =>
      new Promise<void>((r) => {
        server.close(() => r());
        for (const c of open) c.destroy();
      }),
  };
}

/** A local port nothing listens on (bound once, then released). */
export async function deadPort(): Promise<string> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const { port } = s.address() as AddressInfo;
  await new Promise<void>((r) => s.close(() => r()));
  return `127.0.0.1:${port}`;
}
