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

Start the API, then a probe that connects to it:

```bash
cargo run -p pingbb-api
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

| Endpoint | What it does |
|---|---|
| `POST /v1/measurements` | Creates a measurement and answers `202` with its `id`. The body is `{"type":"ping","target":"…"}` plus any ping option (`packets`, `intervalMs`, `timeoutMs`, `payloadSize`, `ttl`, `ipVersion`) and `limit`, the number of probes to ask (default 1, at most 50). |
| `GET /v1/measurements/{id}` | The measurement and one result per probe. `status` is `inProgress` until every probe has answered. |
| `GET /v1/probes` | The probes connected right now. |
| `GET /v1/probes/ws` | The WebSocket probes connect to. See `crates/proto/src/wire.rs` for the protocol. |

Errors are JSON: `{"error":{"type":"…","message":"…"}}`.

### Current limits

- **No authentication or rate limiting.** Anyone who can reach the API can
  make probes send traffic, and anyone can connect as a probe. It listens on
  `127.0.0.1` by default; do not expose it publicly yet.
- **Plain WebSocket only.** The probe does not speak `wss://` yet.
- **In-memory state.** Measurements are kept for an hour and lost on restart,
  and only a single API instance is supported.
- **Random probe selection.** Probes have no location yet, so a measurement
  cannot ask for a country or network.

## Probe

`run` serves the API. `ping` runs one measurement from the command line and
needs no API:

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
