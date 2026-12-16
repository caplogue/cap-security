// The Workers runtime module, for the tests that load the Worker in Node (client-ip, turnstile-origin):
// src/cloud/wplab.ts extends @cloudflare/containers' Container, which imports cloudflare:workers. Node has
// no such module; these tests never create a Durable Object, so empty classes are enough (#2190).
export class DurableObject {
  constructor(
    public ctx?: unknown,
    public env?: unknown,
  ) {}
}
export class WorkerEntrypoint {
  constructor(
    public ctx?: unknown,
    public env?: unknown,
  ) {}
}
