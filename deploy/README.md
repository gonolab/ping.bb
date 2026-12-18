# Running ping.bb on a Linux server

This sets up the API and one probe on a machine with systemd, behind nginx.
The files next to this one are what the steps install:

| File | What it is |
|---|---|
| `pingbb-api.service` | The API, as its own user, listening on `127.0.0.1:8080`. |
| `pingbb-probe.service` | A probe, with the one privilege it needs. |
| `nginx-site.conf` | An nginx site that puts the API behind HTTPS. |

The steps are run as root. The two services were set up this way on Debian
13 (arm64) with systemd 257. The nginx site has passed `nginx -t` on nginx
1.31 but has not carried traffic yet.

## The binaries

Each [release](https://github.com/gonolab/ping.bb/releases) carries an
archive for x86_64 and one for aarch64, with both binaries and the files of
this directory. The binaries are linked statically and run on any Linux of
their architecture. Check the archive against the release's `SHA256SUMS`
before unpacking it:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

```bash
tar -xzf pingbb-linux-x86_64.tar.gz && cd pingbb-linux-x86_64
```

```bash
install -m 0755 pingbb-api pingbb-probe /usr/local/bin/
```

Or build them: on the server, or on a machine with the same architecture
and a C library that is not newer than the server's:

```bash
cargo build --release --locked
```

```bash
install -m 0755 target/release/pingbb-api target/release/pingbb-probe /usr/local/bin/
```

To see that the probe can measure from this machine before anything is
installed, build without `--release`, give `target/debug/pingbb-probe`
`CAP_NET_RAW` and run `scripts/smoke.sh` (see "Tests" in the README).

## The API

The API runs as a user of its own, which owns nothing but the database:

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin pingbb
```

Its configuration is in `/etc/pingbb`, written by root and read by that
user:

```bash
install -d -m 0750 -o root -g pingbb /etc/pingbb
```

```bash
install -m 0640 -o root -g pingbb /dev/null /etc/pingbb/tokens.txt
```

```bash
install -m 0640 -o root -g pingbb /dev/null /etc/pingbb/blocklist.txt
```

```bash
echo '{}' | install -m 0640 -o root -g pingbb /dev/stdin /etc/pingbb/locations.json
```

### The proxy's secret

The API tells callers without a token apart by address, and behind nginx
every connection comes from nginx: the address is whatever
`X-Forwarded-For` says. Anything else on the machine that can connect to
port 8080 could say whatever it likes there, and be a new caller with a
fresh allowance every time. So nginx shows the API a secret, and the API
believes the header only on requests that carry it; any other request is
counted by the address it really came from.

The secret, for the API:

```bash
install -m 0640 -o root -g pingbb /dev/null /etc/pingbb/proxy-secret
```

```bash
openssl rand -hex 32 > /etc/pingbb/proxy-secret
```

And the same secret as the line nginx includes, for root alone:

```bash
install -m 0600 /dev/null /etc/pingbb/proxy-secret.nginx
```

```bash
echo "proxy_set_header X-Pingbb-Proxy-Secret \"$(cat /etc/pingbb/proxy-secret)\";" > /etc/pingbb/proxy-secret.nginx
```

If the line goes into a site file directly instead, as a hosting panel may
want it, see that others on the machine cannot read that file. The secret
is read when the API starts: restart the API and reload nginx after
changing it.

Should nginx not send it, nothing breaks, but every caller without a token
shares the one allowance of `127.0.0.1`, and the API's log says once that a
request came without the proxy's secret.

### Tokens and locations

Create a token for the probe and one for yourself:

```bash
pingbb-api token probe sanjose-1
```

```bash
pingbb-api token client me
```

Each prints the token, which is shown once, and a line to add to
`/etc/pingbb/tokens.txt`. Say where the probe is in
`/etc/pingbb/locations.json`, under the name of its token:

```json
{ "sanjose-1": { "country": "US", "city": "San Jose", "asn": 64500, "network": "Example Cloud" } }
```

Then install and start the service:

```bash
install -m 0644 deploy/pingbb-api.service /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now pingbb-api
```

```bash
journalctl -u pingbb-api -n 20
```

The unit starts the API with tokens required. To open the web page to
everyone, give it `--anonymous` in a drop-in and restart it; see "Rate
limits" in the README for what callers without a token may do. Give it
`--contact` as well, the address the terms, privacy and abuse pages send
people to, and `--public-url`, so that the probes' requests lead back to the
abuse page (see "Terms, privacy and abuse" in the README):

```bash
systemctl edit pingbb-api
```

```ini
[Service]
Environment="PINGBB_API_OPTIONS=--anonymous --contact abuse@example.com --public-url https://ping.example"
```

The tokens, locations and blocklist files are picked up within seconds of a
change: there is no need to restart the API for them, and a restart would
fail the tests in progress. A mistake in one of them is reported in the log
(`journalctl -u pingbb-api`), and the API keeps what the file held before.

To watch over the API, ask `http://127.0.0.1:8080/healthz`, or
`https://your.domain/healthz` from outside; it answers `503` when the API
cannot read its database. For Prometheus, add
`--metrics-listen 127.0.0.1:9100` to `PINGBB_API_OPTIONS` and scrape that
address ("Health and metrics" in the README lists what is counted). Do not
put the metrics behind nginx: they say how much the service is used.

### Public probes

To let anyone run a probe, add `--public-probes` to the API's options, and
say where the databases of addresses are and whom not to take a probe from
(see "Public probes" in the README for what all of this means):

```bash
install -m 0640 -o root -g pingbb /dev/null /etc/pingbb/banned-probes.txt
```

```bash
install -d -m 0750 -o root -g pingbb /etc/pingbb/geoip
```

```bash
systemctl edit pingbb-api
```

```ini
[Service]
Environment="PINGBB_API_OPTIONS=--anonymous --public-probes --geoip-city /etc/pingbb/geoip/GeoLite2-City.mmdb --geoip-asn /etc/pingbb/geoip/GeoLite2-ASN.mmdb --banned-probes /etc/pingbb/banned-probes.txt"
```

The databases are yours to fetch: download GeoLite2 City and GeoLite2 ASN
from your MaxMind account (or the Lite databases from DB-IP), and put the
`.mmdb` files where the options say, readable by the `pingbb` group:

```bash
install -m 0640 -o root -g pingbb GeoLite2-City.mmdb GeoLite2-ASN.mmdb /etc/pingbb/geoip/
```

The API need not be restarted for them: it reads a database within a
minute of the file appearing or being replaced, and says so in its log.
Until then public probes are connected but have no location. MaxMind asks
that the files be kept up to date; its `geoipupdate` tool does that from a
timer, and replaces the files in a way the API picks up.

For probes in mainland China, add `--ip2region` to those options, once for
each file, and put the `.xdb` files of the
[ip2region](https://github.com/lionsoul2014/ip2region) project next to the
others. An address the first database places in China then gets its
province, city and operator from ip2region; every other address is left as
it was (see "Public probes" in the README):

```ini
[Service]
Environment="PINGBB_API_OPTIONS=--anonymous --public-probes --geoip-city /etc/pingbb/geoip/dbip-city-lite.mmdb --geoip-asn /etc/pingbb/geoip/dbip-asn-lite.mmdb --ip2region /etc/pingbb/geoip/ip2region_v4.xdb --ip2region /etc/pingbb/geoip/ip2region_v6.xdb --banned-probes /etc/pingbb/banned-probes.txt"
```

The IPv6 file takes about 200 MB of memory; leave its option out on a
small machine, and IPv6 addresses in China stay as the first database has
them.

Public probes are told apart by address, so all of this depends on the
proxy's secret above: without it every probe seems to come from
`127.0.0.1`, and only one gets in.

To shut a probe out, find its address in the log by the probe ID its
results carry, and add the address or its network to
`/etc/pingbb/banned-probes.txt`:

```bash
journalctl -u pingbb-api | grep 'probe connected'
```

## nginx

`nginx-site.conf` is a whole site: copy it to where your nginx keeps its
sites, put in your name and certificate, test and reload:

```bash
nginx -t && nginx -s reload
```

If the site already exists, for example because a hosting panel made it, the
`location /` block is the part to add. Where the site has locations of its
own that match by regular expression, as panels like to add for `.js` and
`.css` files, write `location ^~ /` instead: without the `^~` those would
answer for the web page's own files.

Check it from another machine:

```bash
curl -s https://api.example.com/v1/limits -H "Authorization: Bearer $PINGBB_TOKEN"
```

The API listens on `127.0.0.1` and believes `X-Forwarded-For` only from
nginx, which shows it the secret set up above. Check that this holds: a
request sent to port 8080 directly, claiming an address, must show up in
`journalctl -u pingbb-api` as `caller=anonymous:127.0.0.1` and not as the
address it claims.

```bash
curl -s -X POST http://127.0.0.1:8080/v1/measurements -H 'Content-Type: application/json' -H 'X-Forwarded-For: 192.0.2.1' -d '{"type":"ping","target":"example.com"}'
```

## The probe

On a machine that only runs a probe, `scripts/install-probe.sh` does all of
this section: it downloads the release for the machine's architecture,
checks it against the release's checksums, installs the binary, the token
and the unit, and starts the service. Read it, then run it as root:

```bash
curl -fsSLO https://raw.githubusercontent.com/gonolab/ping.bb/main/scripts/install-probe.sh
```

```bash
sudo sh install-probe.sh --api wss://api.example.com
```

It asks for the probe's token, or takes it from `--token-file` or the
`PINGBB_PROBE_TOKEN` variable; the command line is no place for a secret.
For an API that takes probes from anyone there is no token to have:

```bash
sudo sh install-probe.sh --api wss://api.example.com --no-token
```

Run again it updates the probe and keeps the token and the API's address;
`--version v0.1.0` installs that release and not the latest, and
`--uninstall` removes everything it installed. It needs systemd 247 or
newer and an x86_64 or aarch64 machine.

By hand, the steps are these. The probe's token goes into a file only root
can read; systemd passes the service a copy:

```bash
install -m 0600 /dev/null /etc/pingbb/probe-token
```

Put the token into it, or leave it empty for an API that takes probes
without one, then install the service and tell it where the API is:

```bash
install -m 0644 deploy/pingbb-probe.service /etc/systemd/system/
```

```bash
systemctl edit pingbb-probe
```

```ini
[Service]
Environment=PINGBB_API=wss://api.example.com
```

```bash
systemctl daemon-reload && systemctl enable --now pingbb-probe
```

```bash
journalctl -u pingbb-probe -n 20
```

A probe on the API's own machine can use `ws://127.0.0.1:8080` instead and
does not depend on nginx then. A probe on another machine needs only
`/usr/local/bin/pingbb-probe`, its token and this unit, which is what the
script above installs.

## Updating

A probe installed by the script is updated by running the script again.
Otherwise install the new binaries over the old ones and restart:

```bash
systemctl restart pingbb-api pingbb-probe
```

Stopping the API fails the tests that are running at that moment; finished
measurements and used allowances are kept (see "Storage" in the README).
Probes reconnect by themselves.

## Backup

Everything worth keeping is `/etc/pingbb` and the database:

```bash
sqlite3 /var/lib/pingbb/api.db ".backup /root/pingbb-api.db"
```
