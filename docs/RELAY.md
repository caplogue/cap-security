# cap relay: a program that uses a secret without holding it

`cap run` hands a program the real values. A program that is an AI agent (or runs code an agent wrote)
can then print them, write them to a file or send them anywhere. `cap relay` starts the program with a
**stand-in** in place of every variable, and a relay on this computer puts the real value back only where
it is needed:

```
cap relay --env TITLE[,TITLE…] --allow HOST[,HOST…] [--port N] -- <command> [args…]
```

- every variable of the `--env` items becomes `cap-relay-<NAME>-<24 hex>` in the program's environment;
- the relay listens on `127.0.0.1` only and ends when the program ends;
- it replaces a stand-in by its real value in **request headers only** (`Authorization: Bearer …`,
  `x-api-key`, `Authorization: Basic …` and any other header), and only toward a host of `--allow`;
- the URL and the body are passed through unchanged, so a stand-in the program leaks stays a stand-in;
- a host that is not in `--allow` gets `403` and nothing is sent to it;
- `--allow` takes exact host names (`api.example.com`, or `api.example.com:8443` for another port):
  no wildcard, no scheme, no path;
- the program gets no `CAP_…` variable (as with `cap run`); a machine key (`cap machine add`,
  `CAP_MACHINE_TOKEN`) can sign in, since the command only reads.

When the program ends the relay prints which name went to which host and how often, never a value:

```
cap relay: on http://127.0.0.1:41873 · 1 variable replaced by stand-ins (API_KEY) · allowed: api.example.com
cap relay: API_KEY -> api.example.com x12
cap relay: refused pastebin.example x1 (not in --allow)
```

## How the program reaches the relay

The program calls `http://127.0.0.1:<port>/<host>/<path>` and the relay calls `https://<host>/<path>`:
the destination is rewritten, and the relay has no certificate of its own.

| | |
|---|---|
| what the program is given | `CAPRELAY_URL` (`http://127.0.0.1:<port>`); `127.0.0.1` and `localhost` added to `NO_PROXY` |
| what changes in the program | the base URL of each service |
| a host that is not allowed | `403` as the answer |
| a host the program reaches some other way | a direct call the program makes itself does not pass the relay and carries the stand-in only |
| extra guard | the `Host` header must be `127.0.0.1:<port>` or `localhost:<port>` (a web page cannot reach it under another name) |
| does not work when | the program has no setting for the base URL |

```sh
# the program reads API_KEY and the base URL from its environment
cap relay --env "Agent keys" --allow api.example.com -- \
  sh -c 'curl -H "Authorization: Bearer $API_KEY" "$CAPRELAY_URL/api.example.com/v1/me"'

# a fixed port, when the base URL has to be written in a settings file beforehand
cap relay --env "Agent keys" --allow api.example.com --port 8765 -- my-agent
#   in the agent's settings: base URL = http://127.0.0.1:8765/api.example.com
```

A second way was built and compared in 2026-12 (`HTTPS_PROXY` with `CONNECT`, ending TLS on this
computer with an authority made for each run, so the program keeps its own `https://` URLs). It was
taken out when this one was chosen as the only way (2026-12-25): no certificate authority to trust, a
smaller relay and a shorter safety story, at the cost of programs whose base URL cannot be changed.

## Telling the agents console

With `CAP_RELAY_REPORT_URL` (the console, `https://…`) and `CAP_RELAY_REPORT_TOKEN` (its `agt_…` key)
set in the environment `cap relay` is started from, the lines above are sent once, when the program
ends, to `POST <url>/api/agents/events`: tool `cap-relay`, the host as target, and a summary such as
`cap relay: API_KEY -> api.example.com x12`. Names, hosts and counts only — never a value and
never a stand-in. Both variables start with `CAP_`, so the program does not get them. A report that
fails is said on standard error and does not change the exit code.

## What it does not do

- It does not stop the program from misusing the secret **toward an allowed host** (the relay cannot
  tell a good request from a bad one). Keep `--allow` to the hosts the secret is for.
- A service that wants the secret in the URL or in the body (a form field, a signed payload) cannot be
  used through the relay: those are never rewritten.
- A program that checks the shape of its key (a fixed prefix or length) may refuse the stand-in.
- WebSocket and other connection upgrades are not relayed (`501`); HTTP/2 is answered as HTTP/1.1.
- The relay calls the allowed hosts directly; it does not go through a proxy of your network.
- Other programs of the same user can reach the relay, but without a stand-in (random, known to the
  started program only) nothing is replaced.

## Tests

`apps/cli/test/relay.test.ts` runs the relay against two local HTTPS servers (one allowed, one not;
their certificates come from the test-only `apps/cli/test/testcert.ts`):

```
 ✓ cap relay > puts the real value into request headers only, toward an allowed host
 ✓ cap relay > answers 403 for a host that is not in --allow and sends nothing there
 ✓ cap relay > leaves the body and the URL as the program wrote them
 ✓ cap relay > listens on 127.0.0.1 only
 ✓ cap relay > stops when the program ends, never prints a value, and reports names and hosts only
 ✓ cap relay: options and parts > takes --env, --allow and --port only
 ✓ cap relay: options and parts > gives the program CAPRELAY_URL
 ✓ cap relay: options and parts > reads host names strictly
 ✓ cap relay: options and parts > replaces stand-ins in a header value, Basic included, and counts each
 ✓ cap relay: options and parts > gives the program the way to the relay and nothing of ours
 ✓ cap relay: options and parts > refuses to report over plain http to another computer
 Tests  11 passed (11)
```

The risky parts and their guards are row D10 of `docs/DANGEROUS.md` (`npm run lint:danger`).
