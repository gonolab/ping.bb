#!/bin/sh
# Backs up what the API cannot get back by itself: its database of
# measurements and used allowances, and its configuration (tokens, the
# proxy's secret, locations, the lists of what is blocked and banned).
#
#   pingbb-backup [--database <FILE>] [--config <DIRECTORY>]
#                 [--to <DIRECTORY>] [--keep-days <DAYS>]
#
# The defaults are /var/lib/pingbb/api.db, /etc/pingbb, /var/backups/pingbb
# and 14 days. Each run writes one archive, pingbb-<UTC time>.tar.gz, that
# holds `api.db` and the configuration directory under its own path, and
# then deletes the archives that are older than the days to keep. The
# databases of addresses (`geoip` in the configuration) are left out: they
# are large and can be downloaded again.
#
# The database is copied through SQLite while the API runs, which gives a
# copy that is whole, and the copy is checked before it is kept. The
# archive holds secrets: it and its directory are readable by root alone.
#
# This protects against a mistake and a damaged file. It does not protect
# against losing the machine: for that the archives have to be copied
# somewhere else.
set -eu

database=/var/lib/pingbb/api.db
config=/etc/pingbb
to=/var/backups/pingbb
keep_days=14

fail() {
    echo "pingbb-backup: $*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || case "$1" in -h | --help) ;; *) fail "$1 needs a value" ;; esac
    case "$1" in
        --database) database=$2; shift 2 ;;
        --config) config=$2; shift 2 ;;
        --to) to=$2; shift 2 ;;
        --keep-days) keep_days=$2; shift 2 ;;
        -h | --help)
            sed -n '2,22s/^# \{0,1\}//p' "$0"
            exit 0
            ;;
        *) fail "unknown option '$1'" ;;
    esac
done
case "$keep_days" in
    '' | *[!0-9]*) fail "--keep-days takes a number of days" ;;
esac
[ -d "$config" ] || fail "$config is not a directory"
[ -d "$to" ] || fail "$to is not a directory: create it, readable by root alone"
case "$config" in
    /*) ;;
    *) fail "--config takes an absolute path" ;;
esac

umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/db"

# --- The database -----------------------------------------------------------

members=""
if [ -f "$database" ]; then
    command -v sqlite3 >/dev/null 2>&1 || fail "sqlite3 is needed to copy the database"
    # SQLite is run as whoever owns the database, as the API is: run as
    # root it could leave files next to the database that the API may then
    # not write.
    owner=$(stat -c %U "$database" 2>/dev/null || echo "")
    if [ "$(id -u)" -eq 0 ] && [ -n "$owner" ] && [ "$owner" != root ]; then
        chmod 0711 "$work"
        chown "$owner" "$work/db"
        as_owner="setpriv --reuid $owner --regid $(stat -c %G "$database") --init-groups"
    else
        as_owner=""
    fi
    $as_owner sqlite3 "$database" ".timeout 10000" ".backup '$work/db/api.db'" ||
        fail "cannot copy $database"
    checked=$($as_owner sqlite3 "$work/db/api.db" "PRAGMA integrity_check;" 2>&1 || true)
    [ "$checked" = ok ] || fail "the copy of $database is damaged: $checked"
    members="-C $work/db api.db"
else
    echo "pingbb-backup: there is no $database: only the configuration is backed up" >&2
fi

# --- The archive ------------------------------------------------------------

name="pingbb-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
# Written under another name first: an archive with its final name is whole.
# shellcheck disable=SC2086
tar -czf "$to/.$name.new" $members -C / --exclude="${config#/}/geoip" "${config#/}" ||
    fail "cannot write the archive"
tar -tzf "$to/.$name.new" >/dev/null || fail "the archive cannot be read back"
mv -f "$to/.$name.new" "$to/$name"
echo "$to/$name: $(wc -c <"$to/$name" | tr -d ' ') bytes"

# Only now that there is a new one are the old ones deleted.
find "$to" -maxdepth 1 -type f -name 'pingbb-*.tar.gz' -mtime +"$keep_days" -exec rm -f {} +
# What a run that was interrupted left behind.
find "$to" -maxdepth 1 -type f -name '.pingbb-*.tar.gz.new' -mmin +60 -exec rm -f {} +
