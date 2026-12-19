# ping.bb

A network measurement platform: probes around the world run ping, traceroute,
MTR, DNS and HTTP measurements on request.

## Layout

| Crate | What it is |
|---|---|
| `crates/proto` | Types shared by every component: measurement options, limits, results, and the probe protocol. This is the wire format. |
| `crates/api` | The API. Clients create measurements over HTTP; probes connect over a WebSocket to run them. It also serves the web page, from `crates/api/web`. |
| `crates/probe` | The probe. Implements measurements natively, with no external `ping` binary. |

## Try it locally

Start the API without authentication, then a probe that connects to it:

```bash
cargo run -p pingbb-api -- --no-auth
```

```bash
cargo run -p pingbb-probe -- run
```

Open <http://127.0.0.1:8080/> for the web page, or create a measurement and
read its result from the command line:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/measurements -H 'content-type: application/json' -d '{"type":"ping","target":"one.one.one.one"}'
```

```bash
curl -s http://127.0.0.1:8080/v1/measurements/<id>
```

## API

| Endpoint | Token | What it does |
|---|---|---|
| `POST /v1/measurements` | client | Creates a measurement and answers `202` with its `id`. The body is `{"type":"…","target":"…"}` plus any option of that type (see below), `limit`, the number of probes to ask (default 1, at most 50), and `locations`, where those probes should be (see "Probe locations"). |
| `GET /v1/measurements/{id}` | client | The measurement and one result per probe. `status` is `inProgress` until every probe has answered. |
| `GET /v1/probes` | client | The probes connected right now, with their location. |
| `GET /v1/limits` | client | What the caller may still ask for (see "Rate limits"). |
| `GET /v1/probes/ws` | probe | The WebSocket probes connect to. See `crates/proto/src/wire.rs` for the protocol. With `--public-probes` it also takes probes without a token (see "Public probes"). |
| `GET /v1/credits` | none | Whose data the service shows, where the makers ask to be named: the databases public probes are located with. |
| `GET /healthz` | none | Whether the API can do its work (see "Health and metrics"). |
| `GET /` | none | The web page (see "Web page"), with `/app.css`, `/app.js` and `/favicon.svg`. |
| `GET /terms`, `/privacy`, `/abuse` | none | What the service may be used for, what it records, and how to have its traffic stopped (see "Terms, privacy and abuse"). |

Errors are JSON: `{"error":{"type":"…","message":"…"}}`.

With `--anonymous`, the endpoints marked "client" also answer without a
token (see "Rate limits").

### Measurement types

| `type` | Options | Result |
|---|---|---|
| `ping` | `packets` (3, at most 16), `intervalMs` (500), `timeoutMs` (2000), `payloadSize` (56), `ttl` (64), `ipVersion` (`v4` or `v6`) | One entry per packet, and loss and round-trip statistics. |
| `traceroute` | `maxHops` (30, the maximum), `queries` per hop (3, at most 5), `timeoutMs` per hop (1000, at most 1500), `protocol` (`icmp`; also `udp`, `tcp`), `port` (with `tcp` only: 80), `ipVersion` | One entry per hop with who answered each packet (address and, where a reverse lookup finds one, hostname) and how fast, and `reached`: whether the target itself answered. |
| `mtr` | `packets` per hop (3, at most 16), `maxHops` (30, the maximum), `timeoutMs` per round (1000, at most 1500), `protocol` and `port` as for a traceroute, `ipVersion` | One entry per hop with who answered, loss and round-trip statistics, and the round-trip time of every packet, and `reached`. |
| `dns` | `queryType` (`A`; also `AAAA`, `CAA`, `CNAME`, `DNSKEY`, `DS`, `HTTPS`, `MX`, `NS`, `NSEC`, `NSEC3PARAM`, `PTR`, `RRSIG`, `SOA`, `SRV`, `SVCB`, `TXT`), `resolver` (hostname or IP; the probe's system resolver if left out), `port` (of a named resolver: 53), `protocol` (`udp` or `tcp`), `dnssec` (`false`), `trace` (`false`), `timeoutMs` (3000, at most 5000), `ipVersion` | The response code, header flags, the answer and authority records, and how long the resolver took; for a trace also every server asked on the way. |
| `http` | `protocol` (`https` or `http`), `port` (the protocol's own), `method` (`HEAD`; also `GET`, `OPTIONS`), `path` (`/`, may carry a query), `httpVersion` (`auto`; also `1.1`, `2`), `host` (the name to ask the server for, if not the target; ports of services that are not HTTP, such as 22 and 25, are refused), `timeoutMs` (10000, at most 15000), `ipVersion` | The status, the HTTP version, headers, the start of the body, the TLS version, cipher suite, negotiated protocol and certificate, and how long resolving, connecting, the TLS handshake, the first byte and the download took. |

Traceroute and MTR send ICMP echo requests unless `protocol` says otherwise,
which is worth trying when a path looks cut off: a firewall that drops echo
requests often lets a connection to a web server through.

- `udp` sends datagrams to port 33434, where nothing is expected to listen;
  the target has answered when it says that the port is closed. The port is
  not a choice, so that this cannot be used to find out which UDP ports of a
  host are closed.
- `tcp` sends connection attempts to `port`. The target has answered when it
  accepts or refuses the connection, and the result does not say which; an
  accepted connection is reset at once and no data is sent over it. An
  answer of the target that takes longer than 950 ms counts as lost. The
  port may not be that of a well-known service outside the web, such as
  22 or 25, the same ones an HTTP measurement refuses: whether such a
  service answers at all is what a scan would be after. Port 53 is taken.

MTR sends one packet to every hop per round and one round per second. Loss
at a hop in the middle of a path that the hops after it do not share is
usually that router limiting its own ICMP answers, not packets being dropped.
When the target does not answer, the hops end three silent ones after the
last that did.

For a DNS `PTR` query the target may be an IP address, which is turned into
its reverse-lookup name. A DNS query is sent once, with one exception: an
answer that did not fit a UDP datagram is asked for again over TCP, and the
result's `protocol` says `tcp` then. If the resolver does not take TCP, the
result is the cut-off answer, with `flags.truncated`. A resolver that is named can
be asked on another `port` than 53, though not on the ports of other
well-known services. With `dnssec` the query asks for the DNSSEC records
that go with the answer: the signatures over it (`RRSIG`), or the proof that
there is nothing to answer with. Whether the resolver validated the answer
is in `flags.authenticData` either way; the probe does not validate anything
itself.

With `trace` the probe asks no resolver. It does what a resolver does: it
asks a root server, which names the servers of the top-level domain, asks
one of those, and so on down to a server that answers for the name's own
zone. `trace` in the result lists every server asked, with the zone it was
asked for, how long it took and what it said; the last of them is the
answer, which the rest of the result repeats. This shows what the zone's own
servers say rather than what a resolver remembers, and where a delegation is
broken or slow.

- A trace cannot be given a `resolver`. It uses IPv4 unless `ipVersion` says
  `v6`.
- A referral is followed only to a zone below the one just asked that the
  name lies in, at most ten times, and a trace as a whole may take 30
  seconds.
- A server that does not answer is passed over for another of its zone, up
  to three times. An answer that does not fit a datagram is asked for again
  over TCP, as outside a trace.
- When a zone's servers are named in another zone, their addresses are not
  part of the referral, and the probe's own resolver is asked for those of
  up to four of them.
- The servers are named by the zones above them, so each one is checked
  like a target: a private address is never asked, and neither is one on
  the blocklist.

An HTTP measurement makes one request without a body. Over `https` it is
made in HTTP/2 if the server prefers that and in HTTP/1.1 otherwise, as a
browser decides it; `httpVersion` settles it beforehand, and with `2` a
server that does not speak HTTP/2 fails the measurement. Over plain `http`
the request is always HTTP/1.1. `httpVersion` in the result says what was
spoken, and `tls.alpn` what the handshake agreed on. Redirects are
reported, not followed, and at most 8 KiB of the response body is downloaded.
A certificate that does not verify does not fail the measurement: the request
is still made, and `tls.verified` and `tls.error` say what was wrong. With
`host`, the request goes to the target's address but asks for another name,
which shows what one particular server of a site answers.

What a target can make long is cut short in a result, and the result says
so: a DNS result holds the first 50 records of the answer and of the
authority section (`recordsTruncated`) and the first 1024 characters of a
record's data (`truncated` on the record), and a certificate its first 50
alternative names (`subjectAltNamesTruncated`). A router's name is left
out if it is longer than a hostname can be. A result that is still too
large for the API loses an HTTP body, then the headers, and fails
otherwise.

Results never describe the network a probe sits in:

- A router's address is left out of traceroute, MTR and ping results when it
  is private.
- So are the address and the name of the first hop of a path, which is the
  probe's own gateway, and of every router in the network the probe
  connects from (the /24 of an IPv4 address, the /48 of an IPv6 address):
  they would give away most of the probe's address. The API takes them out
  before it stores a result, so this holds for every probe. The hop's
  round-trip times stay.
- The API knows one address of a probe, of one family. A probe that
  connects over IPv4 and traces a path over IPv6, or the other way round,
  leaves out the routers around the public addresses of its own
  interfaces itself. What stays open is the address a probe has only
  behind a router, in the family it does not connect with: of such a path
  the first hop is hidden and the rest is not.
- A ping sent with a `ttl` of 1 reaches that same gateway and nothing
  else, so its result does not say who turned the packets back either.
- The address of a probe's system resolver is never reported. That
  resolver may know the network the probe sits in, so it is not asked for
  names that are not of the public internet (those ending in `.lan`,
  `.local`, `.internal`, `.home.arpa` and the like), and an answer from
  it fails the measurement if any record in it, of whatever type, belongs
  to such a name or holds one, or holds a private address.
- A target whose name leads to a private address is refused without saying
  which address.
- Reverse lookups of private addresses are refused.

The probe's public address is not hidden from the target of a measurement,
and cannot be: any server a probe sends a packet to sees where it comes
from, and one that answers an HTTP request may put it into its response.
Whoever runs a measurement against a server of their own learns the address
of the probe that ran it.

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

The file is read again within five seconds of a change, with no restart: a
token added to it works from then on, and a token taken out of it stops
working. A probe whose token is taken out, or replaced by another under the
same name, is disconnected at once; that is how to turn a probe away and
what to do about a token that leaked. If the file is changed into something
that cannot be read, the API says so in its log and keeps the tokens it had.

The API refuses to start without either `--tokens` or `--no-auth`.

A probe is listed under the name of its token (`"name":"tokyo-1"`), and has
one connection at a time: when the same token connects again, the older
connection is closed.

Clients send their token the same way:

```bash
curl -s -X POST https://api.example.com/v1/measurements -H "Authorization: Bearer $PINGBB_TOKEN" -H 'content-type: application/json' -d '{"type":"ping","target":"one.one.one.one"}'
```

### Rate limits

Limits are counted in tests. One test is one probe running one measurement,
so a measurement that five probes run costs five. A measurement is charged
for the probes it found, not for those it asked for, and one that is refused
costs nothing.

The heavier measurements take more from a caller's allowance, for every
probe that runs them:

| Measurement | Counts as |
|---|---|
| `ping`, `dns`, `http` | 1 test |
| `traceroute` | 2 tests |
| `dns` with `trace` | 2 tests |
| `mtr` | 2 tests for up to 4 rounds (`packets`), one more for every 4 rounds beyond: 5 for the largest, 16 |

Against the limit of a target each of them counts as one: what reaches the
target is about the same, and the rest goes to the routers on the way.

| Limit | Default | Flag |
|---|---|---|
| Each client token | 1000 tests per hour | `--client-limit`, or `limit=` on the token's line |
| Each address without a token | 100 tests per hour | `--anonymous-limit` |
| The addresses of one IPv6 /48 without a token, together | 4 × `--anonymous-limit` | `--anonymous-limit-per-48` |
| The addresses of one IPv6 /32 without a token, together | 64 × `--anonymous-limit` | `--anonymous-limit-per-32` |
| Each target, over all callers together | 100 tests per minute | `--target-limit` |
| Each caller, in requests of any kind | 600 requests per minute | `--request-limit` |

- An allowance refills evenly: with 100 per hour, one test comes back every
  36 seconds. There is no window that has to end first.
- A client that should have more than the others, or less, gets its own
  allowance in the tokens file, in tests per hour:

  ```text
  client monitoring  <sha256 of the token>  limit=20000
  ```

  Like the rest of that file it takes effect within seconds. What the
  client has used stays used when its allowance changes.
- Without `--anonymous`, a caller needs a client token. With it, callers
  without a token are let in and counted by address; this is what opens the
  web page to everyone. An IPv6 address counts as its /64, and the
  addresses of a /48 and of a /32 share a wider allowance on top of their
  own: a /48 is what one site or one free tunnel is given and holds 65,536
  of those /64s, so without that, one such network would have as many
  allowances. Somebody in a network whose shared allowance is used up is
  told so, and sees nothing left in `GET /v1/limits`. A request that
  presents a token is always judged by that token, so a wrong one is
  answered `401` and is not treated as no token at all. With `--no-auth`
  nobody has a token, and everyone is counted by address.
- The limit per target is what keeps the probes from being used to flood
  somebody: many callers who each stay within their own allowance still
  cannot aim more than that at one target. The target is the host a
  measurement sends traffic to; for a DNS measurement that names a
  `resolver`, it is the resolver.
- A name is counted as the domain it was registered under: `a.example.com`
  and `b.example.com` are both `example.com`, and `www.example.co.uk` is
  `example.co.uk`. Otherwise a caller could get around the limit with names
  made up on the spot, which all end up at the same name servers. Where a
  registered domain starts is read off the
  [Public Suffix List](https://publicsuffix.org/), which is compiled in; it
  also knows the services that give their users names, so `alice.github.io`
  and `bob.github.io` are two targets. An address is a target of its own.
- Each probe also refuses to measure one address more than 30 times a
  minute, whatever the API asks. Only the probe sees the address behind a
  name, so this is where many names for one address are caught.

The last of these is not about the probes but about the API itself:
reading a result costs no test, and without it nothing would keep a caller
from asking a thousand times a second. Every request to a `/v1` endpoint
counts, by client token or by address; one too many is answered `429` with
the error type `too_many_requests` and a `Retry-After` header, and is not
counted itself. The web page waits that long and asks again. The pages and
their files are not counted: that is the reverse proxy's to limit.

A response to `POST /v1/measurements` says where the caller stands:
`RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset`, the seconds
until the whole allowance is back. A measurement over a limit is answered
`429` with the error type `rate_limited` or `target_rate_limited` and a
`Retry-After` header. `GET /v1/limits` reports the same without creating
anything:

```json
{"authenticated":false,"limit":100,"remaining":97,"windowSeconds":3600,"resetSeconds":108,"target":{"limit":100,"windowSeconds":60}}
```

Behind a reverse proxy every connection comes from the proxy, so the API has
to be told where the proxy reports the client's address:

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --anonymous --client-ip-header X-Forwarded-For
```

Only the last address in that header is used: it is the one the proxy
added, and anything before it was sent by the client.

That still believes every request that reaches the API, and on the proxy's
own machine anything can: a process that connects to the API's port
directly can claim to be any address, each with a fresh allowance. Give the
proxy a secret to show:

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --anonymous --client-ip-header X-Forwarded-For --proxy-secret-file proxy-secret
```

The file holds 24 to 256 characters without spaces, such as the output of
`openssl rand -hex 32`, and the proxy sends the same in an
`X-Pingbb-Proxy-Secret` header with every request. The address in the
header is then believed only on requests that carry the secret; any other
request is counted by the address its connection came from.
`deploy/README.md` sets this up for nginx. Without a secret the API warns
when it starts.

Every measurement is logged with who created it, its type, its target and
the number of probes, so that a complaint about traffic from a probe can be
traced. For callers without a token, "who" is their address.

### Blocklist

Whoever asks not to be measured goes into the blocklist, a text file with
one hostname, IP address or network per line:

```text
# Asked on 2026-12-01 not to be measured.
example.com        # the name and every name under it
192.0.2.0/24
2001:db8:1::/48
198.51.100.7
```

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --blocklist blocklist.txt
```

- A measurement that names a listed target is answered `403` with the error
  type `target_blocked`, whoever asks, and costs nothing. Every name and
  address in the request counts: the target, the `resolver` and the queried
  name of a DNS measurement, and the `host` of an HTTP measurement.
- A hostname covers every name under it, so `example.com` also blocks
  `www.example.com`. It does not cover the addresses behind it: list those
  as well if they must not be measured under another name.
- Listed addresses are also refused by the probes. A name that is not
  listed can lead to an address that is, and only the probe sees the
  address behind a name. The API sends the addresses and networks to every
  probe with a token when it connects and whenever the list changes; the
  test of a probe that resolves a target to one of them fails with a
  message saying so. The names stay with the API.
- A public probe is told none of it: the list names who asked to be left
  alone, and anybody can connect such a probe. While one is connected the
  API resolves the name in a request itself, and answers `403` if that
  leads to a listed address. A name it cannot resolve within two seconds
  goes to the probes with a token only. The API and a probe may be given
  different addresses for a name, so this can miss; a public probe's
  result from a listed address is then not handed out, and the log says
  that it happened.
- The file is read again within five seconds of a change, with no restart.
  If it then holds a mistake, or is gone, the API logs that and keeps the
  list it had. At startup a file that cannot be used stops the API instead.
- Measurements already handed to the probes are not called back.

### Probe locations

The API learns where a probe is from a locations file, a JSON object with one
entry per probe, keyed by the name of the probe's token:

```json
{
  "tokyo-1": { "country": "JP", "region": "Tokyo", "city": "Tokyo", "latitude": 35.68, "longitude": 139.69, "asn": 64500, "network": "Example Networks" },
  "frankfurt-1": { "country": "DE" }
}
```

Only `country`, an ISO 3166-1 alpha-2 code, is required; the continent
follows from it. Pass the file with `--locations`:

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --locations locations.json
```

Like the tokens file it is read again within five seconds of a change, and
the probes that are connected move to where the file now says they are. A
probe does not report its own location, which could not be trusted, and one
that is not listed has none: it still runs measurements that ask for no
location.

A measurement says where it wants its probes with `locations`, a list of up
to 16 places. Each place gives one or more of `continent` (`AF`, `AN`, `AS`,
`EU`, `NA`, `OC` or `SA`), `country`, `region` (the province or state),
`city`, `asn` and `network` (part of the operator's name), and a probe must
meet all that are given. Names are compared as the probe has them, without
regard to letter case: a probe in mainland China that was located by
ip2region (see "Public probes") has its province, city and operator in
Chinese, so it is asked for with `{ "region": "广东省", "network": "电信" }`.
Probes are chosen at random among those that match:

```json
{ "type": "ping", "target": "one.one.one.one", "limit": 4, "locations": [{ "country": "JP" }, { "continent": "EU" }] }
```

Here the four probes are spread evenly over Japan and Europe, and a place
with too few probes leaves its share to the other. Alternatively every place
names its own `limit`, and the measurement has none:

```json
{ "type": "ping", "target": "one.one.one.one", "locations": [{ "city": "Tokyo", "limit": 2 }, { "asn": 64500, "limit": 1 }] }
```

A measurement gets fewer probes than it asked for when there are not enough,
and is refused with `422` when there is none at all. The location of each
probe is part of its result.

### Public probes

With `--public-probes` anyone can run a probe: one that connects without a
token is taken in. The probes the operator gave a token stay what they
were; a probe that presents a token is still judged by it, so a mistyped
token is refused and does not quietly turn the probe into a stranger's.

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --public-probes --geoip-city GeoLite2-City.mmdb --geoip-asn GeoLite2-ASN.mmdb
```

A public probe is known by the address it connects from and by nothing
else:

- It has no name, and is marked `"public": true` in the list of probes and
  in every result it reports. The web page shows the mark. Its address is
  never shown; it is in the API's log, which is how a probe that
  misbehaves can be found.
- It is where its address is, according to the databases below. It does not
  say where it is, and the locations file says nothing about it.
- One address has one public probe (an IPv6 /64 counts as one address), a
  /24 has four (IPv6: a /48), an IPv6 /32 has sixteen
  (`--max-public-probes-per-32`), and `--max-public-probes` are connected
  at once, 500 by default. A probe there is no room for is told so and asks
  again every five minutes. A second probe behind an address does not push
  the first one out.
- One address may ask to connect twelve times a minute and is answered
  `429` beyond that.
- It is given a measurement only where the operator has no probe: one that
  names a place gets public probes if no probe with a token is there, and
  one that names none gets them only while no probe with a token is
  connected at all. Public probes add places to the service; where it has
  probes of its own, how many strangers connect changes nothing.

Behind a reverse proxy this needs `--client-ip-header`, and should have
`--proxy-secret-file` (see "Rate limits"): otherwise every probe seems to
come from the proxy's address, and only the first gets in.

**Where an address is** comes from databases in MaxMind's format, which the
API does not ship and does not download: `--geoip-city` for the country,
region, city and coordinates, `--geoip-asn` for the network. Either may be
left out, but without a country a probe has no location.

| Database | Where from | Asks for |
|---|---|---|
| GeoLite2 City (or Country) and GeoLite2 ASN | [MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/), with a free account and its licence key | Agreeing to the GeoLite2 licence, keeping the files up to date, and naming MaxMind where the data is shown |
| DB-IP City Lite and ASN Lite | [DB-IP](https://db-ip.com/db/lite.php), no account | Naming DB-IP, with a link, where the data is shown |
| IPinfo Lite: country and network in one file, no city | [IPinfo](https://ipinfo.io/developers/ipinfo-lite-database), with an account's token | Naming IPinfo, with a link, where the data is shown |

IPinfo Lite can be given as either option: as `--geoip-city` alone it
supplies the country and the network, and as `--geoip-asn` it supplies the
network next to another maker's cities.

**Mainland China** is looked up a second time. The databases above are
right about the country and often wrong about the province and city of a
Chinese address, so with `--ip2region <FILE>` there is one decision on top
of them:

- an address that `--geoip-city` places in mainland China (`CN`; Hong Kong,
  Macao and Taiwan have codes of their own) gets its province, city and
  operator from [ip2region](https://github.com/lionsoul2014/ip2region), in
  Chinese as that database writes them: `广东省`, `深圳市`, `电信`;
- every other address is what `--geoip-city` and `--geoip-asn` say, and
  ip2region is not asked.

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --public-probes --geoip-city dbip-city-lite.mmdb --geoip-asn dbip-asn-lite.mmdb --ip2region ip2region_v4.xdb --ip2region ip2region_v6.xdb
```

The files are `data/ip2region_v4.xdb` and `data/ip2region_v6.xdb` of that
project; each says which addresses it holds, and the option is given once
for each. With the IPv4 file alone, IPv6 addresses stay as the first
databases have them. For an address in China:

- the region and the city are ip2region's alone. What it does not know is
  left out: a city the first database guessed is not kept next to a
  province it may not be in, and neither are that guess's coordinates;
- the network's name is ip2region's operator if it names one, and the AS
  number stays that of `--geoip-asn`, as ip2region has none;
- if ip2region does not list the address, or places it outside China, the
  two disagree and the location stays what the first databases say.

`GET /v1/credits` returns the line each maker asks for, and the web page
shows it at its foot; ip2region asks for none. The files are looked at
once a minute and read again when they are replaced; one that is not there
when the API starts is read when it appears. They are held in memory:
about 60 MB for GeoLite2 City, a few for the country and ASN databases,
and by its makers' figures about 20 MB for ip2region's IPv4 file and about
200 MB for its IPv6 file. Such a database is right about the country most
of the time and about the city less often, and a probe behind a VPN is
where the VPN is.

**Shutting a probe out.** `--banned-probes <FILE>` lists the addresses and
networks no public probe is taken from, one per line as in the blocklist.
It is read again within five seconds of a change, and a connected probe it
then lists is dropped. The address of a public probe is in the log line of
its connection, next to the ID its results carry.

**What this does not do.** Nothing proves that a public probe measured what
it reports. The API checks that a result is of the kind that was asked
for, and nothing more; whoever reads a result sees whether its probe was
public and decides what that is worth. A public probe learns the targets of
the measurements it is given. It is not told the blocklist; see
"Blocklist" for what that leaves open.

### Probe versions

A probe ignores the options it is too old to know: asked for a traceroute
over TCP, a probe from before that existed sends ICMP and reports it as
asked. `--min-probe-version 0.2.0` turns away every probe older than that,
with a token or without. Such a probe logs that it has to be upgraded and
asks again once an hour. The version of each probe is in the list of
probes.

### Web page

The API serves a page at `/` that runs measurements from the browser: pick a
type and a target, choose how many probes and where they should be, and read
each probe's result as it arrives. A measurement keeps its address
(`/#m=<id>`), so a result can be shared as a link for as long as the API
remembers it.

- The page is four static files compiled into the API binary. There is no
  build step and nothing is loaded from another site.
- It uses the same endpoints as any other client, so it needs a client token
  unless the API runs with `--anonymous` or `--no-auth`. The page asks for
  the token when the API wants one and keeps it in the browser's local
  storage; "Token" in the header sets, replaces or forgets it. The page
  itself is public; only the API calls are not.
- It shows how many tests the visitor has left (see "Rate limits").
- The location choices come from the probes connected at that moment.
- What probes report, such as router names, DNS records and HTTP headers and
  bodies, comes from the network and is shown as text only. A
  `Content-Security-Policy` header also forbids inline scripts and anything
  from another origin.

### Terms, privacy and abuse

Whoever opens a service like this to others owes them three things, and the
API serves a page for each, linked from the foot of every page:

| Page | What it says |
|---|---|
| `/terms` | What the service may be used for and what not, that results can be read by anyone with their link, and that nothing is promised. |
| `/privacy` | What is recorded about a caller and for how long: the measurement, the log entry and the count for the rate limit. |
| `/abuse` | For someone who sees traffic from a probe: what it is, how much of it there can be, and how to get on the blocklist. |

Say where you can be reached with `--contact`, an email address or an
`https://` URL; all three pages end in it:

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --anonymous --contact abuse@example.com
```

Without it the pages say that no contact was published, and an API started
with `--anonymous` warns about that: the address is how the owner of a
target asks for the measuring to stop.

The privacy page says that the log is kept "for as long as it is needed".
If yours is deleted after a fixed time, say so with `--log-retention-days`,
and the page names that time instead. The API only says it: it writes its
log to standard output and deletes nothing, so the number has to be what
the journal, or whatever else holds the log, is set to ("Logs" in
[deploy/README.md](deploy/README.md) sets that up).

The same goes for backups. A measurement that the API has deleted is still
in the backups of the database that were made while it was stored. If you
make any, pass `--backup-retention-days` with the number of days a backup
is kept, and the page says that a copy of a measurement can last that much
longer. The backup script in `deploy` leaves out what callers have used of
their allowances, which is kept by their address, so that the page's word
on that holds for the backups too.

Someone who finds a probe's request in a server log should be able to get
to the abuse page from there. Tell the API where its pages are with
`--public-url`, and every probe names the abuse page in the `User-Agent` of
its HTTP measurements:

```text
User-Agent: pingbb-probe/0.1.0 (+https://ping.example/abuse)
```

A ping or a DNS query cannot say where it comes from; for those the owner
of a target has only the probe's address to go by.

The pages describe what this software does, and take the numbers they quote
(how long measurements are kept, the limit per target) from how the API was
started. They are not legal advice and know nothing of the law where you
are; read them before you rely on them. What the reverse proxy in front of
the API logs, and how long the system keeps the API's own log, is up to you:
the privacy page only says that such logs exist.

### Health and metrics

`GET /healthz` is for a load balancer or an uptime check. It needs no token
and is not counted against any limit:

```json
{"status":"ok","probes":3}
```

It answers `503` with `"status":"unavailable"` when the API cannot read its
storage. An API without probes is running, so it answers `200` with
`"probes":0`; alert on that number if no probe is a problem for you.

The API also counts what it does, for [Prometheus](https://prometheus.io/)
or anything else that reads its text format. The counts say how much the
service is used, so they are not on the API's own port: give them an
address of their own that only your monitoring can reach.

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --metrics-listen 127.0.0.1:9100
```

```bash
curl -s http://127.0.0.1:9100/metrics
```

| Metric | What it says |
|---|---|
| `pingbb_build_info{version}` | The version that is running. |
| `pingbb_start_time_seconds` | When the API started. |
| `pingbb_probes_connected` | Probes connected right now. |
| `pingbb_public_probes_connected` | Those of them that came without a token. |
| `pingbb_probes_refused_total{reason}` | Probes turned away: `banned`, `attempts` (connecting too often), `full`, `address`, `network` (no room), `outdated`, `browser` (a web page opened the probes' socket); and `wrong_result`, results that were not of the kind asked for. |
| `pingbb_probe_connections_total` | Times a probe connected; a probe that keeps reconnecting shows here. |
| `pingbb_measurements_created_total{type}` | Measurements accepted, by type. |
| `pingbb_tests_created_total{type}` | Tests handed to probes: one for each probe of a measurement. |
| `pingbb_measurements_refused_total{reason}` | Valid requests turned down: `caller_limit`, `target_limit`, `overloaded`, `blocked`, `no_probes`, `storage`. |
| `pingbb_tests_reported_total{status}` | Tests a probe reported on, `finished` or `failed`. |
| `pingbb_tests_lost_total{reason}` | Tests the API failed itself: `probe_disconnected` or `timed_out`. |
| `pingbb_requests_refused_total` | Requests answered `429` for coming too fast. |
| `pingbb_stored_measurements`, `pingbb_stored_tests`, `pingbb_stored_bytes` | What is kept right now, and the room it takes. |
| `pingbb_storage_up` | `1` while the API can read its storage and write to it. |

Nothing in them names a caller or a target.

### Storage

Measurements and what callers have used of their allowances are kept in a
SQLite database. Without `--database` it lives in memory and is gone when
the API stops, which is fine for trying things out. Give it a file to keep
both across restarts:

```bash
cargo run -p pingbb-api -- --tokens tokens.txt --database /var/lib/pingbb/api.db
```

| | In memory | With `--database` | Flag |
|---|---|---|---|
| A measurement stays readable for | 1 hour | 7 days | `--retention-hours` |
| Tests kept at most | 50,000 | 1,000,000 | `--max-stored-tests` |
| Room they take at most | 256 MiB | 4 GiB | `--max-stored-mb` |

- Past the number of tests, or the room, the oldest measurements are
  forgotten before their time is up. A test takes from under 1 KB for a
  ping to some 10 KB for an HTTP response with a full body, so a million
  of them are a few gigabytes as a rule. It is the room that bounds what
  the disk has to hold: a result is as large as a probe makes it, up to
  64 KiB. The room is counted as the text that is stored; the file is
  about a third larger, and does not shrink when measurements are
  forgotten, though it does not grow past that either.
- Every report of a probe is written as it arrives. A test that was still
  running when the API stopped can never be reported on, since its probe
  was asked over a connection that is gone; when the API starts again the
  test is failed with a message saying so, and the rest of its measurement
  is as it was.
- Used allowances are saved every minute and when the API is stopped with
  Ctrl-C or `SIGTERM`, so a restart does not hand everybody a full
  allowance. After a crash, up to the last minute of use is forgotten. The
  limit per target is not saved: it is counted over a minute.
- The file is created readable by the API's user alone, because it names
  the addresses of callers without a token for as long as they have
  something in use. SQLite keeps two more files next to it, ending in
  `-wal` and `-shm`; they belong to the database and move with it.
- A power cut can lose the last moments of writes but does not damage the
  file. `sqlite3 api.db ".backup copy.db"` copies it while the API runs.
- SQLite is compiled into the API; nothing has to be installed for it.

### TLS

The API itself speaks plain HTTP. To expose it, keep it on `127.0.0.1` and
put a TLS-terminating reverse proxy in front; WebSocket upgrades must be
passed through. With Caddy, which also obtains the certificate:

```text
api.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy puts the client's address in `X-Forwarded-For`; start the API with
`--client-ip-header X-Forwarded-For` so that callers without a token are
told apart (see "Rate limits").

[deploy/](deploy/README.md) has systemd units for the API and a probe and an
nginx site, with the steps to set them up on a Linux server.

### Current limits

- **Rate limits have gaps.** Reading is not limited, only creating
  measurements; a reverse proxy can limit requests as such. Every test costs
  the same, whether it is one ping or an MTR of 16 rounds. The API counts a
  target by the name it is given, so many names for one address are only
  caught by the probes' own cap.
- **The blocklist only knows what it is told.** Listing a name does not
  list the addresses behind it. A traceroute to somewhere else still names
  the routers of a listed network it passes through. And whoever runs a
  probe with a token sees the listed addresses and networks.
- **Every client token has the same allowance.**
- **No TLS in the API itself.** It relies on a reverse proxy for that.
- **A single API instance.** The database is a local file and the probes
  are connections to one process, so the API cannot be run as several
  instances, and stopping it drops every probe until it is back.
- **DNS answers are not validated.** A measurement can ask for the DNSSEC
  records and reports whether the resolver validated the answer, but the
  probe checks no signature itself, in a trace either.
- **HTTP has no HTTP/3**, no custom request headers and no compressed
  responses.
- **Public probes are taken on trust.** What one reports is not compared
  with what other probes see, a measurement cannot ask for trusted probes
  only, and a public probe is where a database says its address is, which
  can be wrong.

## Probe

To run a probe as a service on a Linux machine, see "The probe" in
[`deploy/README.md`](deploy/README.md): `scripts/install-probe.sh` installs
one from a release in one step, and `scripts/update-probes.sh` updates the
probes of many machines at once.

`run` serves the API. Give it the API's URL and the probe's token, either in
the `PINGBB_PROBE_TOKEN` environment variable or in a file:

```bash
pingbb-probe run --api wss://api.example.com --token-file /etc/pingbb/token
```

An API that takes probes from anyone (see "Public probes") needs no token:

```bash
pingbb-probe run --api wss://api.example.com
```

An empty token file means the same, so that a service can be set up either
way. Such a probe is listed without a name, as a public one, wherever its
address is said to be.

- `wss://` URLs are verified against the public root certificates built
  into the probe. `--ca-file <PEM>` trusts the certificates in that file
  instead, for an API behind a private certificate authority.
- The probe refuses to send its token over plain `ws://` to another machine,
  where anyone on the path could read it. `--allow-plaintext` lifts this for
  a network you trust.
- When the connection drops, the probe reconnects with exponential backoff,
  up to a minute. Told that the API has no room for it, it asks again
  every five minutes; told that it is too old, once an hour.
- Stopped with Ctrl-C or `SIGTERM`, the probe closes its connection first, so
  the API knows that it left and did not just lose its network.
- The probe runs at most 8 tests at once, whichever connection to the API
  they came over, and measures one address at most 30
  times a minute, whatever the API asks. The traffic leaves from the network
  of whoever hosts the probe, so these caps do not depend on the API.
- The probe does not measure the addresses on the API's blocklist (see
  "Blocklist"). The one-off commands below do not know that list.

`ping`, `traceroute`, `mtr`, `dns` and `http` run one measurement from the
command line and need no API:

```bash
cargo run -p pingbb-probe -- ping one.one.one.one
```

```bash
cargo run -p pingbb-probe -- ping 2606:4700:4700::1111 -c 5 --json
```

```bash
cargo run -p pingbb-probe -- traceroute one.one.one.one
```

```bash
cargo run -p pingbb-probe -- traceroute one.one.one.one --tcp --port 443
```

```bash
cargo run -p pingbb-probe -- mtr one.one.one.one -c 10
```

```bash
cargo run -p pingbb-probe -- dns one.one.one.one -t AAAA -r 1.1.1.1
```

```bash
cargo run -p pingbb-probe -- dns one.one.one.one --trace --dnssec
```

```bash
cargo run -p pingbb-probe -- http https://one.one.one.one/ -X GET
```

```bash
cargo run -p pingbb-probe -- http https://one.one.one.one/ --http1.1
```

Run any of them with `--help` for all options.

### Permissions

A ping is sent through an unprivileged ICMP datagram socket or through a
raw socket.

- **macOS**: works without privileges, through the datagram socket.
- **Linux**: grant the binary `CAP_NET_RAW`
  (`setcap cap_net_raw+ep pingbb-probe`), and the probe uses a raw socket;
  the systemd unit in [deploy/](deploy/README.md) grants it to the service
  instead. Without it, allow datagram ICMP sockets for the probe's group
  (`sysctl net.ipv4.ping_group_range="0 2147483647"`), and a ping works in
  part.

In part, because Linux does not hand the ICMP errors (destination
unreachable, time exceeded) to a datagram socket. A ping through one sees
its replies and reports everything else as a timeout: with a `ttl` too low
to arrive, that is every packet. So a ping takes the raw socket where the
probe may open one. Traceroute and MTR are built on these errors and do
not work at all without it.

A traceroute or an MTR with `--udp` or `--tcp` reads the routers' answers
from a raw socket on every system, so on macOS these two need root.

### Target policy

Private, loopback and otherwise reserved addresses are refused, including
hostnames that resolve to one, so a probe cannot be used to scan the network
it sits in. This covers the resolver a DNS measurement names, too, and an
HTTP request goes to exactly the address that was checked. For the
same reason results leave out what would describe the probe's own network
(see "Measurement types").

A probe does not measure itself either: services on its machine may answer
a request from the machine's own public address that they answer from
nowhere else. The probe refuses the addresses of its own interfaces. The
API does not ask a probe for the address it connects from, which behind a
router is on no interface of the probe, and if a name leads a probe there
all the same, its result is not kept.

That leaves the addresses neither of them can see: the public address of a
machine behind a router when the probe reaches its API another way, from
127.0.0.1 on the API's own machine or over the other IP family. Name them
to the probe, up to eight:

```bash
pingbb-probe run --api wss://api.example.com --own-address 203.0.113.7 --own-address 2001:db8:7::1
```

The probe then treats them as it treats the addresses of its interfaces,
for what it measures and for the routers it names, and tells the API, which
asks another probe for them.

`--allow-private` lifts all of it for local development.

## Tests

```bash
cargo test --workspace
```

The tests pass on a machine that may not send ICMP at all. To see that the
probe really measures where you run it, build the workspace and let it
measure the machine itself:

```bash
scripts/smoke.sh
```

This starts an API and a probe from `target/debug`, or from the directory
you name, and runs a ping, a traceroute, an MTR and an HTTP measurement
against `127.0.0.1`. CI runs both on Linux and macOS.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE)
or the [MIT license](LICENSE-MIT), at your option.
