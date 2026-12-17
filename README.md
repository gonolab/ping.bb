# ping.bb

A network measurement platform: probes around the world run ping (and later
traceroute, DNS and HTTP) measurements on request.

## Layout

| Crate | What it is |
|---|---|
| `crates/proto` | Types shared by every component: measurement options, limits, results, and the probe protocol. This is the wire format. |
| `crates/api` | The API. Clients create measurements over HTTP; probes connect over a WebSocket to run them. |
| `crates/probe` | The probe. Implements measurements natively, with no external `ping` binary. |

## Try it locally

Start the API without authentication, then a probe that connects to it:

```bash
cargo run -p pingbb-api -- --no-auth
```

```bash
cargo run -p pingbb-probe -- run
```

Create a measurement and read its result:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/measurements -H 'content-type: application/json' -d '{"type":"ping","target":"one.one.one.one"}'
```

```bash
curl -s http://127.0.0.1:8080/v1/measurements/<id>
```

## API

| Endpoint | Token | What it does |
|---|---|---|
| `POST /v1/measurements` | client | Creates a measurement and answers `202` with its `id`. The body is `{"type":"ping","target":"…"}` plus any ping option (`packets`, `intervalMs`, `timeoutMs`, `payloadSize`, `ttl`, `ipVersion`) and `limit`, the number of probes to ask (default 1, at most 50). |
| `GET /v1/measurements/{id}` | client | The measurement and one result per probe. `status` is `inProgress` until every probe has answered. |
| `GET /v1/probes` | client | The probes connected right now. |
| `GET /v1/probes/ws` | probe | The WebSocket probes connect to. See `crates/proto/src/wire.rs` for the protocol. |

Errors are JSON: `{"error":{"type":"…","message":"…"}}`.

### Authentication

Every request carries a token in an `Authorization: Bearer <token>` header. A
probe token lets a probe connect and nothing else; a client token lets a
caller create and read measurements and list probes. A request without a
valid token is answered `401`, one with a token of the other role `403`.

Generate a token for each probe and each client:

```bash
cargo run -p pingbb-api -- token probe tokyo-1
```

This prints the token, which goes to the probe, and a line for the API's
tokens file. The file holds only SHA-256 digests, one
`<role> <name> <sha256>` per line, so the tokens cannot be read back from it:

```text
probe  tokyo-1  <sha256 of the token>
client website  <sha256 of the token>
```

Start the API with it:

```bash
cargo run -p pingbb-api -- --tokens tokens.txt
```

The file is read once at startup: restart the API after adding or removing a
token. Probes reconnect on their own. The API refuses to start without
either `--tokens` or `--no-auth`.

A probe is listed under the name of its token (`"name":"tokyo-1"`), and has
one connection at a time: when the same token connects again, the older
connection is closed.

Clients send their token the same way:

```bash
curl -s -X POST https://api.example.com/v1/measurements -H "Authorization: Bearer $PINGBB_TOKEN" -H 'content-type: application/json' -d '{"type":"ping","target":"one.one.one.one"}'
```

### TLS

The API itself speaks plain HTTP. To expose it, keep it on `127.0.0.1` and
put a TLS-terminating reverse proxy in front; WebSocket upgrades must be
passed through. With Caddy, which also obtains the certificate:

```text
api.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### Current limits

- **No rate limiting.** A client token can create measurements without
  bound, so hand them out only to callers you trust.
- **No TLS in the API itself.** It relies on a reverse proxy for that.
- **In-memory state.** Measurements are kept for an hour and lost on restart,
  and only a single API instance is supported.
- **Random probe selection.** Probes have no location yet, so a measurement
  cannot ask for a country or network.

## Probe

`run` serves the API. Give it the API's URL and the probe's token, either in
the `PINGBB_PROBE_TOKEN` environment variable or in a file:

```bash
pingbb-probe run --api wss://api.example.com --token-file /etc/pingbb/token
```

- `wss://` URLs are verified against the public root certificates built
  into the probe. `--ca-file <PEM>` trusts the certificates in that file
  instead, for an API behind a private certificate authority.
- The probe refuses to send its token over plain `ws://` to another machine,
  where anyone on the path could read it. `--allow-plaintext` lifts this for
  a network you trust.
- When the connection drops, the probe reconnects with exponential backoff.

`ping` runs one measurement from the command line and needs no API:

```bash
cargo run -p pingbb-probe -- ping one.one.one.one
```

```bash
cargo run -p pingbb-probe -- ping 2606:4700:4700::1111 -c 5 --json
```

Run `cargo run -p pingbb-probe -- ping --help` for all options.

### Permissions

The probe first tries an unprivileged ICMP datagram socket and falls back to a
raw socket.

- **macOS**: works without privileges.
- **Linux**: either allow datagram ICMP sockets for the probe's group
  (`sysctl net.ipv4.ping_group_range="0 2147483647"`), or grant the binary
  `CAP_NET_RAW` (`setcap cap_net_raw+ep pingbb-probe`).

On Linux datagram sockets, ICMP errors (destination unreachable, time
exceeded) are not delivered to the probe, so those packets are reported as
timeouts. Raw sockets report them.

### Target policy

Private, loopback and otherwise reserved addresses are refused, including
hostnames that resolve to one, so a probe cannot be used to scan the network
it sits in. `--allow-private` lifts this for local development.

## Tests

```bash
cargo test --workspace
```
