#!/bin/sh
# Fetches the free databases of addresses the API can be given, and replaces
# the files it reads when a database has changed. The API notices within a
# minute and need not be restarted.
#
#   pingbb-geoip-update [--dir <DIRECTORY>] [<database> ...]
#
# The databases, and the files they are kept in:
#
#   dbip-city     DB-IP City Lite, monthly      dbip-city-lite.mmdb
#   dbip-asn      DB-IP ASN Lite, monthly       dbip-asn-lite.mmdb
#   ip2region-v4  ip2region, IPv4 addresses     ip2region_v4.xdb
#   ip2region-v6  ip2region, IPv6 addresses     ip2region_v6.xdb
#
# Without a name all four are fetched; the directory is /etc/pingbb/geoip
# unless another is given. GeoLite2 is not fetched here: MaxMind's own
# geoipupdate does that, with the account it needs.
#
# A file is replaced only by one that is whole: it has to look like what it
# is meant to be, and must not be much smaller than the file it replaces. A
# download that fails leaves the old file where it is and makes this exit
# with an error, after the other databases had their turn.
set -eu

DBIP="https://download.db-ip.com/free"
IP2REGION="https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data"

dir=/etc/pingbb/geoip
names=""

fail() {
    echo "pingbb-geoip-update: $*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir)
            [ "$#" -ge 2 ] || fail "--dir needs a value"
            dir=$2
            shift 2
            ;;
        -h | --help)
            sed -n '2,22s/^# \{0,1\}//p' "$0"
            exit 0
            ;;
        dbip-city | dbip-asn | ip2region-v4 | ip2region-v6)
            names="$names $1"
            shift
            ;;
        *) fail "unknown database or option '$1'" ;;
    esac
done
[ -n "$names" ] || names="dbip-city dbip-asn ip2region-v4 ip2region-v6"
[ -d "$dir" ] || fail "$dir is not a directory"
command -v curl >/dev/null 2>&1 || fail "curl is needed"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Fetches a URL into a file. A status that is not success is a failure, and
# so is a transfer that stops for a minute.
fetch() {
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        --speed-limit 1024 --speed-time 60 --retry 2 --output "$2" "$1"
}

size_of() {
    wc -c <"$1" | tr -d ' '
}

# Whether a file is a MaxMind database of the given type: such a file ends
# with its description, which names the type after a marker.
is_mmdb() {
    [ "$(size_of "$1")" -ge 1048576 ] || return 1
    tail -c 131072 "$1" | LC_ALL=C grep -a -q 'MaxMind\.com' || return 1
    tail -c 131072 "$1" | LC_ALL=C grep -a -q "$2"
}

# Whether a file is an ip2region database of the given kind of address: its
# header says which layout it has (2 or 3) and, from 3 on, which addresses.
is_xdb() {
    # The header and the table every such file starts with.
    [ "$(size_of "$1")" -gt 524544 ] || return 1
    # Names of their own: sh has one set of variables for all functions.
    xdb_layout=$(od -A n -t u1 -N 2 "$1" | tr -s ' ' | sed 's/^ //')
    xdb_family=$(od -A n -t u1 -j 16 -N 2 "$1" | tr -s ' ' | sed 's/^ //')
    case "$xdb_layout" in
        "2 0") [ "$2" = 4 ] ;;
        "3 0") [ "$xdb_family" = "$2 0" ] ;;
        *) return 1 ;;
    esac
}

# Puts a checked download in the place of the file the API reads. Moved
# into place, so the API never reads half a file.
install_database() {
    from=$1
    to=$2
    if [ -f "$to" ]; then
        if cmp -s "$from" "$to"; then
            echo "$(basename "$to"): unchanged"
            return 0
        fi
        # A database does not shrink by half from one release to the next;
        # one that did is more likely to be broken than new.
        old_size=$(size_of "$to")
        new_size=$(size_of "$from")
        if [ "$new_size" -lt $((old_size / 2)) ]; then
            echo "$(basename "$to"): the download is $new_size bytes and the file it would replace $old_size: not replaced" >&2
            return 1
        fi
    fi
    cp "$from" "$to.new"
    chmod 0640 "$to.new"
    # Readable by whoever may read the directory, which is the API.
    chown --reference="$dir" "$to.new" 2>/dev/null || true
    mv -f "$to.new" "$to"
    echo "$(basename "$to"): replaced ($(size_of "$to") bytes)"
}

# DB-IP names its files after the month they are of. The file of this month
# appears in its first days; until then the one of last month is current.
dbip() {
    kind=$1
    type=$2
    target="$dir/dbip-$kind-lite.mmdb"
    stamp="$dir/.dbip-$kind-lite.release"
    year=$(date -u +%Y)
    month=$(date -u +%m)
    month=${month#0}
    this=$(printf '%04d-%02d' "$year" "$month")
    if [ "$month" -eq 1 ]; then
        last=$(printf '%04d-12' $((year - 1)))
    else
        last=$(printf '%04d-%02d' "$year" $((month - 1)))
    fi
    for release in "$this" "$last"; do
        if [ -f "$target" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$release" ]; then
            echo "$(basename "$target"): already the release of $release"
            return 0
        fi
        if fetch "$DBIP/dbip-$kind-lite-$release.mmdb.gz" "$work/$kind.mmdb.gz" 2>"$work/error"; then
            gzip -t "$work/$kind.mmdb.gz" || {
                echo "dbip-$kind: the download of $release is not a whole gzip file" >&2
                return 1
            }
            gzip -d -c "$work/$kind.mmdb.gz" >"$work/$kind.mmdb"
            rm -f "$work/$kind.mmdb.gz"
            is_mmdb "$work/$kind.mmdb" "$type" || {
                echo "dbip-$kind: the download of $release is not a $type database" >&2
                return 1
            }
            install_database "$work/$kind.mmdb" "$target" || return 1
            rm -f "$work/$kind.mmdb"
            printf '%s\n' "$release" >"$stamp"
            return 0
        fi
    done
    echo "dbip-$kind: cannot download the release of $this or of $last: $(cat "$work/error")" >&2
    return 1
}

# ip2region has one file that changes in place. The server says whether it
# is still the one fetched last, so that it is not downloaded again.
ip2region() {
    family=$1
    target="$dir/ip2region_v$family.xdb"
    etag="$dir/.ip2region_v$family.etag"
    new="$work/v$family.xdb"
    [ -f "$target" ] || rm -f "$etag"
    [ -f "$etag" ] || : >"$work/no-etag"
    if ! curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        --speed-limit 1024 --speed-time 60 --retry 2 \
        --etag-compare "$([ -f "$etag" ] && echo "$etag" || echo "$work/no-etag")" \
        --etag-save "$work/v$family.etag" \
        --output "$new" "$IP2REGION/ip2region_v$family.xdb" 2>"$work/error"; then
        echo "ip2region-v$family: cannot download: $(cat "$work/error")" >&2
        return 1
    fi
    if [ ! -s "$new" ]; then
        echo "$(basename "$target"): unchanged"
        return 0
    fi
    is_xdb "$new" "$family" || {
        echo "ip2region-v$family: the download is not an ip2region database of IPv$family addresses" >&2
        return 1
    }
    install_database "$new" "$target" || return 1
    rm -f "$new"
    [ ! -s "$work/v$family.etag" ] || cp "$work/v$family.etag" "$etag"
}

failed=0
for name in $names; do
    case "$name" in
        dbip-city) dbip city DBIP-City-Lite || failed=1 ;;
        dbip-asn) dbip asn DBIP-ASN-Lite || failed=1 ;;
        ip2region-v4) ip2region 4 || failed=1 ;;
        ip2region-v6) ip2region 6 || failed=1 ;;
    esac
done
exit "$failed"
