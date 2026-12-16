# ping.bb

A network measurement platform: probes around the world run ping (and later
traceroute, DNS and HTTP) measurements on request.

## Layout

| Crate | What it is |
|---|---|
| `crates/proto` | Types shared by every component: measurement options, limits and results. This is the wire format. |
| `crates/probe` | The probe. Implements measurements natively, with no external `ping` binary. |

## Probe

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
