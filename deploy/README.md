# Running ping.bb on a Linux server

This sets up the API and one probe on a machine with systemd, behind nginx.
The files next to this one are what the steps install:

| File | What it is |
|---|---|
| `pingbb-api.service` | The API, as its own user, listening on `127.0.0.1:8080`. |
| `pingbb-probe.service` | A probe, with the one privilege it needs. |
| `nginx-site.conf` | An nginx site that puts the API behind HTTPS. |
| `pingbb-geoip-update.sh`, `.service`, `.timer` | Fetches the free databases of addresses once a week. |
| `pingbb-backup.sh`, `.service`, `.timer` | Backs up the database and the configuration every night. |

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

The checksums come from the same release as the archive, so they show
that the download is whole, not where it was built. For that, GitHub signs
a statement for each release, from 0.2.4 on, that its archives were built
by this repository's release workflow from the tagged commit, and keeps it
apart from the release's files. GitHub's command line program, `gh`,
checks an archive against it:

```bash
gh attestation verify pingbb-linux-x86_64.tar.gz --repo gonolab/ping.bb --signer-workflow gonolab/ping.bb/.github/workflows/release.yml --deny-self-hosted-runners
```

`install-probe.sh`, `update-api.sh` and `update-probes.sh` do the same
with `--verify`, and install nothing that does not pass. The first two
need `gh` on the machine that is installed to; the third checks on your
own machine and copies what it checked to the probes, so that they need
nothing.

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
`/etc/pingbb/tokens.txt`.

Printed like that, the token is on the screen and in whatever keeps what
the terminal showed. To add a probe without ever showing its token, send
the output to a file only root can read. The two indented lines in it are
the token and the line for the tokens file, in that order: append the
second to the tokens file, keep the first as the probe's token file, and
remove the output:

```bash
(umask 077 && pingbb-api token probe tokyo-1 >tokyo-1.out)
```

```bash
sed -n 's/^  //p' tokyo-1.out | sed -n 2p >>/etc/pingbb/tokens.txt
```

```bash
(umask 077 && sed -n 's/^  //p' tokyo-1.out | sed -n 1p >tokyo-1.token)
```

```bash
rm tokyo-1.out
```

`tokyo-1.token` is what `install-probe.sh --token-file` asks for on the
probe's machine (see "The probe" below). Copy it there with `scp`, and
remove both copies once the probe is installed: the script keeps one of its
own, and the API never needed the token, only the line.

Say where the probe is in `/etc/pingbb/locations.json`, under the name of
its token:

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

**Keeping them up to date.** DB-IP publishes its Lite databases every
month and ip2region changes its files in place. `pingbb-geoip-update.sh`
fetches the four files named above into `/etc/pingbb/geoip` and replaces
one only when it has changed and the download is whole; the API then reads
it within a minute. Install it with its timer, which runs it once a week:

```bash
install -m 0755 pingbb-geoip-update.sh /usr/local/sbin/pingbb-geoip-update
```

```bash
install -m 0644 pingbb-geoip-update.service pingbb-geoip-update.timer /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now pingbb-geoip-update.timer
```

The unit names all four databases; take out the ones the API is not given.
Run it once by hand to fetch them the first time, and read what it did:

```bash
systemctl start pingbb-geoip-update && journalctl -u pingbb-geoip-update -n 10
```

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
newer and an x86_64 or aarch64 machine; the probe's unit has run on systemd
249, 252 and 257.

A machine that does not reach GitHub, or not every time, as it is in
mainland China, is brought the release instead. On a machine that does
reach it, fetch the script, the archive for the probe's architecture and
the checksums, and check the archive against them:

```bash
curl -fsSLO https://raw.githubusercontent.com/gonolab/ping.bb/main/scripts/install-probe.sh
```

```bash
curl -fsSLO https://github.com/gonolab/ping.bb/releases/latest/download/pingbb-linux-x86_64.tar.gz
```

```bash
curl -fsSLO https://github.com/gonolab/ping.bb/releases/latest/download/SHA256SUMS
```

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

Copy the script and the archive to the probe's machine, and install from
the archive there:

```bash
scp install-probe.sh pingbb-linux-x86_64.tar.gz root@probe.example.com:
```

```bash
sudo sh install-probe.sh --api wss://api.example.com --archive pingbb-linux-x86_64.tar.gz
```

With `--archive` the script downloads nothing, and has no checksums to hold
the archive against: the check above is the only one. The probe itself
needs GitHub for nothing, only the API.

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

The unit names no API of its own: started without that drop-in, the probe
logs that the API URL is not valid and stays stopped.

```bash
journalctl -u pingbb-probe -n 20
```

A probe on the API's own machine can use `ws://127.0.0.1:8080` instead and
does not depend on nginx then. A probe on another machine needs only
`/usr/local/bin/pingbb-probe`, its token and this unit, which is what the
script above installs.

## Updating

Two scripts do it. On the API's machine, `scripts/update-api.sh` downloads
the latest release and checks it, runs the backup service if it is
installed, replaces the API and whatever units and scripts of this
directory the release changed, restarts the API and waits for it to answer.
If it does not, everything is put back and the old API started again:

```bash
curl -fsSLO https://raw.githubusercontent.com/gonolab/ping.bb/main/scripts/update-api.sh
```

```bash
sh update-api.sh --check
```

```bash
sh update-api.sh
```

`--check` says what would change and changes nothing; `--version v0.2.1`
installs that release and not the latest. Only what is installed is
replaced, and drop-ins, `/etc/pingbb` and the database are left alone.

A probe installed by `install-probe.sh` is updated by running that script
again, which keeps its token and the address of its API. For probes on
many machines, `scripts/update-probes.sh` does that over SSH from your own
machine, given a file that names them:

```
root@tokyo-1.example
root@192.0.2.7 port=2222
root@198.51.100.9 offline    # does not reach GitHub: the release is copied to it
```

```bash
scripts/update-probes.sh --check probes.txt
```

```bash
scripts/update-probes.sh --api https://api.example.com probes.txt
```

It asks every machine what it runs, updates the first one alone and stops
there if that fails, then updates the rest several at a time, and with
`--api` ends by counting the probes the API lists by version. Without
`--version` it looks up the latest release once and gives every machine
that one. The file is yours to keep, and not in the repository: it says
where your probes are.

By hand, download the new release, check it as under "The binaries",
install the new binaries over the old ones and restart:

```bash
install -m 0755 pingbb-api pingbb-probe /usr/local/bin/
```

```bash
systemctl restart pingbb-api pingbb-probe
```

Compare the units in the archive's `deploy` directory with the ones in
`/etc/systemd/system` as well: a release may change them, and then they are
installed again, followed by `systemctl daemon-reload`.

Stopping the API fails the tests that are running at that moment; finished
measurements and used allowances are kept (see "Storage" in the README).
Probes reconnect by themselves.

## The probe's own addresses

A probe does not measure the machine it runs on, and does not name the
routers next to it. It goes by the addresses of its interfaces, and the API
by the address the probe connects from. Three kinds of probe have an
address that neither sees:

- a machine with a private address on its interface that is reached at a
  public one, as most machines in a cloud are, whose probe runs next to
  the API and connects to it at `127.0.0.1`;
- such a machine with an address of the other IP family than the one it
  reaches the API over;
- a probe that reaches its API through a VPN or a private network.

Compare the addresses the machine has with the one it is reached at, which
is the one you log in to it at, or the one its provider shows for it:

```bash
ip -brief address
```

If the public address is not among the interfaces' addresses, name it to
the probe, with every other public address of the machine:

```ini
# systemctl edit pingbb-probe
[Service]
Environment="PINGBB_PROBE_OPTIONS=--own-address 203.0.113.7"
```

```bash
systemctl daemon-reload && systemctl restart pingbb-probe
```

The quotes go around the whole of it: without them systemd ends the
variable at the space, the probe is started with `--own-address` and no
address, and stops with a complaint about that. Look at
`journalctl -u pingbb-probe` after the restart. The option may be given up
to eight times. The probe tells the API these
addresses, which then asks other probes for them; nobody else is told.

## Tighter limits on the network

The units bound what the services take of the machine: memory, threads and
open files. What they may reach on the network is left open, because the
answer depends on one thing the units cannot know: where the machine's
resolver is. Look it up, then add what follows.

```bash
grep nameserver /etc/resolv.conf
```

**The probe** refuses private and reserved targets by itself. systemd can
put a second fence behind that, which holds even if the probe were to get
a target wrong: the private networks next to it, and the address where
cloud providers serve a machine's credentials, are then out of its reach
altogether.

```ini
# systemctl edit pingbb-probe
[Service]
IPAddressDeny=10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10
# The resolver, if it is in one of those ranges; leave the line out if not.
IPAddressAllow=10.0.0.2
```

Two things come with it. A resolver in one of those ranges that is not
allowed leaves the probe unable to look up anything, the API's name
included: it logs that and stays disconnected. And the routers of a
private network between the probe and the internet are no longer heard:
in a path they show as hops that did not answer, where they showed as
hops with no address before.

**The API** listens on this machine, for nginx, and connects to nothing
but the resolver: it looks up the names that are to be measured by probes
without a token. It can be held to exactly that.

```ini
# systemctl edit pingbb-api
[Service]
IPAddressDeny=any
IPAddressAllow=localhost
# The resolver, if it is not on this machine; leave the line out if it is.
IPAddressAllow=192.0.2.53
```

Without its resolver the API still runs, and that is easy to miss: names
are then measured by the probes with a token only. Ask for a measurement
of a name and see that a public probe takes part. Do not add this to an
API that is reached directly, without a proxy on the same machine.

Both take a systemd that runs on the unified control group hierarchy,
which every current distribution does; an older one ignores the lines and
says so in the journal.

```bash
systemctl daemon-reload && systemctl restart pingbb-api pingbb-probe
```

## Backup

Everything worth keeping is `/etc/pingbb` and the database.
`pingbb-backup.sh` writes both into one archive in `/var/backups/pingbb`
and deletes the archives of 14 days ago and before. The database is copied
through SQLite while the API runs, so the `sqlite3` program has to be
installed, and the databases of addresses are left out, as they can be
fetched again. So is what callers have used of their allowances: it is kept
by their address, and the privacy page says that it is dropped within the
hour. The archive holds the tokens and the proxy's secret, so it and its
directory are readable by root alone:

```bash
install -d -m 0700 /var/backups/pingbb
```

```bash
install -m 0755 pingbb-backup.sh /usr/local/sbin/pingbb-backup
```

```bash
install -m 0644 pingbb-backup.service pingbb-backup.timer /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now pingbb-backup.timer
```

The timer runs it every night; run it once by hand and look at what it
wrote:

```bash
systemctl start pingbb-backup && ls -l /var/backups/pingbb
```

The archives hold measurements that the API has deleted since, for as long
as they are kept. Tell the API, so that the privacy page says so: add
`--backup-retention-days 14` to `PINGBB_API_OPTIONS`. As with the log, the
two numbers are yours to keep the same, and copies of the archives that
you keep elsewhere are yours to delete in time.

This protects against a mistake and a damaged file, not against losing
the machine: for that, copy the archives somewhere else. To restore, stop
the API, unpack an archive, put `api.db` back as `/var/lib/pingbb/api.db`
owned by `pingbb` (removing the `api.db-wal` and `api.db-shm` next to it)
and the files of `etc/pingbb` back where they were, and start the API.
Every caller's allowance is full again after that.

## Logs

Both services log to the journal. The API's log names who asked for each
measurement, by token or by address, and the address of every probe that
connects without a token; the privacy page tells people so. The journal
keeps entries until it runs out of its share of the disk, which can be a
long time. To keep the ping.bb log for a time of its own without changing
how long the rest of the system's log is kept, give the two services a
journal namespace:

```ini
# /etc/systemd/journald@pingbb.conf
[Journal]
Storage=persistent
MaxFileSec=1day
MaxRetentionSec=7day
```

```ini
# /etc/systemd/system/pingbb-api.service.d/logs.conf, and the same for pingbb-probe
[Service]
LogNamespace=pingbb
```

```bash
systemctl daemon-reload && systemctl restart pingbb-api pingbb-probe
```

A file is started every day and files with entries older than a week are
deleted. Tell the API, so that the privacy page says "7 days" and not "as
long as it is needed": add `--log-retention-days 7` to `PINGBB_API_OPTIONS`.
The two numbers are yours to keep the same; the API deletes no log itself.

The log is then read with the namespace named, also where this page says
`journalctl -u pingbb-api`:

```bash
journalctl --namespace pingbb -u pingbb-api -f
```

What was logged before the change stays in the system's journal until that
lets go of it. The web server in front of the API keeps an access log of
its own, with every caller's address, and how long is set there.

## The clock

Measurements are stamped with the server's time, and allowances and the
retention of measurements are counted by it. Check that the clock is
synchronized:

```bash
timedatectl show -p NTPSynchronized
```

If it says `no` and the machine has no time service, `systemd-timesyncd` is
the smallest one:

```bash
apt install systemd-timesyncd && timedatectl set-ntp true
```
