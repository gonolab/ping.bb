#!/bin/sh
# Updates the ping.bb API on the machine it is installed on (see
# deploy/README.md for installing it).
#
#   sudo sh update-api.sh
#   sudo sh update-api.sh --version v0.2.1
#   sudo sh update-api.sh --check
#
# It downloads the release for this machine's architecture, checks it against
# the release's checksums, backs up with the backup service if that is
# installed, and replaces
#
#   /usr/local/bin/pingbb-api
#   the units in /etc/systemd/system and the scripts in /usr/local/sbin that
#   came from an earlier release, where the new release changed them
#
# then restarts the API and waits for it to answer. If it does not, the old
# files are put back and the old API is started again. They are put back as
# well if a file cannot be replaced, or if the update is interrupted, so
# that what is installed is one release or the other and never some of each.
#
# Only what is installed is replaced: a machine without the backup timer does
# not get one. Drop-ins, /etc/pingbb and the database are not touched. The
# probe is not updated either: that is what install-probe.sh is for.
set -eu

REPOSITORY="gonolab/ping.bb"
# The units and scripts of a release, and where deploy/README.md puts them.
UNITS="pingbb-api.service pingbb-backup.service pingbb-backup.timer pingbb-geoip-update.service pingbb-geoip-update.timer"
SCRIPTS="pingbb-backup pingbb-geoip-update"
# Seconds the new API has to answer its health check.
PATIENCE=30

version="latest"
archive=""
root=""
check=false
backup=true
keep_units=false
verify=false

usage() {
    cat <<'USAGE'
Usage: update-api.sh [options]

  --version <TAG>   Release to install, e.g. v0.2.1 (default: the latest)
  --archive <FILE>  Install from this release archive and download nothing.
                    Its checksum is not looked at: check it where you
                    downloaded it
  --verify          Also check that the archive was built by the project's
                    release workflow at GitHub. Needs the gh program
  --check           Say what would change, and change nothing
  --no-backup       Do not run the backup service first
  --keep-units      Replace the binary only, and leave the units and scripts
                    as they are even where the release changed them
  --root <DIR>      Work on DIR instead of / and leave systemd alone, to look
                    at what would be installed
  -h, --help        Show this
USAGE
}

fail() {
    echo "update-api: $*" >&2
    exit 1
}

# The value of an option, or a complaint that it is missing.
value() {
    [ "$#" -ge 2 ] || fail "$1 needs a value"
    printf '%s' "$2"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) version=$(value "$@"); shift 2 ;;
        --archive) archive=$(value "$@"); shift 2 ;;
        --check) check=true; shift ;;
        --no-backup) backup=false; shift ;;
        --keep-units) keep_units=true; shift ;;
        --verify) verify=true; shift ;;
        --root) root=$(value "$@"); shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option '$1'" ;;
    esac
done

root=${root%/}
binary="$root/usr/local/bin/pingbb-api"
unit_dir="$root/etc/systemd/system"
script_dir="$root/usr/local/sbin"

# With --root nothing outside that directory is touched, so there is nothing
# to be root for and no service to manage.
staged() {
    [ -n "$root" ]
}

if ! staged; then
    [ "$(uname -s)" = Linux ] || fail "this updates a Linux service"
    $check || [ "$(id -u)" -eq 0 ] || fail "run this as root, e.g. with sudo"
    command -v systemctl >/dev/null 2>&1 || fail "systemd is needed, and there is no systemctl here"
fi
[ -f "$binary" ] && [ -f "$unit_dir/pingbb-api.service" ] ||
    fail "no API is installed here: deploy/README.md says how to install one"

case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) fail "there is no release for $(uname -m): build the API from source" ;;
esac
name="pingbb-linux-$arch"

# --- The release ------------------------------------------------------------

work=$(mktemp -d)
# Set to keep that directory: it then holds the only copy of a file that
# could not be put back.
keep_work=false
trap '$keep_work || rm -rf "$work"' EXIT

download() {
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --output "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --https-only --output-document "$2" "$1"
    else
        fail "curl or wget is needed to download the release"
    fi
}

# Checks that the archive was built by this repository's release workflow on
# one of GitHub's own machines: GitHub signs a statement of that for every
# release, and keeps it apart from the release's files. The checksums only
# say that the download is what the release holds.
verify_provenance() {
    command -v gh >/dev/null 2>&1 ||
        fail "--verify needs gh, GitHub's command line program (https://cli.github.com), signed in with 'gh auth login'"
    gh attestation verify "$1" --repo "$REPOSITORY" \
        --signer-workflow "$REPOSITORY/.github/workflows/release.yml" \
        --deny-self-hosted-runners >"$work/verified" 2>&1 || {
        sed 's/^/    /' "$work/verified" >&2
        fail "GitHub does not vouch for $(basename "$1") as a build of $REPOSITORY: nothing was installed"
    }
    echo "GitHub vouches for $(basename "$1") as a build of $REPOSITORY's release workflow."
}

if [ -z "$archive" ]; then
    case "$version" in
        latest) base="https://github.com/$REPOSITORY/releases/latest/download" ;;
        *[!A-Za-z0-9._-]*) fail "'$version' is not the name of a release" ;;
        *) base="https://github.com/$REPOSITORY/releases/download/$version" ;;
    esac
    archive="$work/$name.tar.gz"
    echo "Downloading $name.tar.gz ($version) ..."
    download "$base/$name.tar.gz" "$archive" || fail "cannot download $base/$name.tar.gz"
    download "$base/SHA256SUMS" "$work/SHA256SUMS" || fail "cannot download the checksums of the release"

    command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is needed to check the download"
    expected=$(awk -v file="$name.tar.gz" '$2 == file || $2 == "*" file { print $1 }' "$work/SHA256SUMS")
    actual=$(sha256sum "$archive" | awk '{ print $1 }')
    [ -n "$expected" ] || fail "the release lists no checksum for $name.tar.gz"
    [ "$expected" = "$actual" ] || fail "the download does not match its checksum: nothing was installed"
else
    [ -r "$archive" ] || fail "cannot read $archive"
fi
if $verify; then
    verify_provenance "$archive"
fi

tar -xzf "$archive" -C "$work" "$name/pingbb-api" "$name/deploy" ||
    fail "$archive is not a release archive for $arch"
release="$work/$name"
if staged; then
    old_version="the installed API"
    new_version="the release"
else
    # The wrong architecture or a broken download shows here, not in the
    # journal of a service that keeps failing.
    new_version=$("$release/pingbb-api" --version) || fail "the downloaded API does not run on this machine"
    old_version=$("$binary" --version 2>/dev/null) || old_version="an API that does not run"
fi

# --- What the release changes -----------------------------------------------

# One line for each file to replace: where it comes from in the release, a
# tab, where it is installed, a tab, its mode.
plan="$work/plan"
: >"$plan"
consider() {
    # A file that was never installed is not this script's to add.
    [ -f "$1" ] && [ -f "$2" ] || return 0
    cmp -s "$1" "$2" || printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$plan"
}
consider "$release/pingbb-api" "$binary" 0755
if ! $keep_units; then
    for unit in $UNITS; do
        consider "$release/deploy/$unit" "$unit_dir/$unit" 0644
    done
    for script in $SCRIPTS; do
        consider "$release/deploy/$script.sh" "$script_dir/$script" 0755
    done
fi

if [ ! -s "$plan" ]; then
    echo "Nothing to do: $old_version is installed, and its units and scripts are those of the release."
    exit 0
fi
echo "$old_version is installed; the release is $new_version. It changes:"
echo
while IFS='	' read -r _ target _; do
    echo "    ${target#"$root"}"
done <"$plan"
echo
if $check; then
    echo "Nothing was changed."
    exit 0
fi

# --- Backing up -------------------------------------------------------------

if ! staged && $backup; then
    if [ -f "$unit_dir/pingbb-backup.service" ]; then
        echo "Backing up ..."
        systemctl start pingbb-backup.service ||
            fail "the backup failed, so nothing was installed: see 'journalctl -u pingbb-backup', or pass --no-backup"
    else
        echo "No backup service is installed here: going on without a backup."
    fi
fi

# --- Installing -------------------------------------------------------------

# What is replaced is kept until the new API has answered: a copy of every
# file is made before the first one is touched.
kept="$work/kept"
mkdir "$kept"
number=0
while IFS='	' read -r _ target _; do
    number=$((number + 1))
    cp -p "$target" "$kept/$number" ||
        fail "cannot keep a copy of ${target#"$root"}: nothing was installed"
done <"$plan"

# How many files of the plan were replaced, the one that is being replaced
# included, and whether systemd has been told of them: what there is to undo.
installed=0
reloaded=false

# Puts the files that were replaced back as they were.
put_back_files() {
    number=0
    while IFS='	' read -r _ target _; do
        number=$((number + 1))
        [ "$number" -le "$installed" ] || break
        rm -f "$target.new"
        # The one that was being replaced may be as it was.
        if cmp -s "$kept/$number" "$target"; then
            continue
        fi
        if ! { cp -p "$kept/$number" "$target.new" && mv -f "$target.new" "$target"; }; then
            keep_work=true
            echo "update-api: cannot put back ${target#"$root"}: what it was is kept as $kept/$number" >&2
        fi
    done <"$plan"
    installed=0
}

# For an update that is cut off, by a closed terminal for one: the machine
# is left with what it had.
interrupted() {
    trap '' HUP INT TERM
    echo "update-api: interrupted: putting back what was installed" >&2
    put_back_files
    if $reloaded; then
        systemctl daemon-reload
        systemctl restart pingbb-api.service || true
    fi
    exit 1
}
trap interrupted HUP INT TERM

while IFS='	' read -r source target mode; do
    # Moved into place, so that a program that is running keeps the file it
    # started from until it is restarted.
    installed=$((installed + 1))
    if ! { install -m "$mode" "$source" "$target.new" && mv -f "$target.new" "$target"; }; then
        failed=${target#"$root"}
        # Nothing was restarted yet, so the old API has run all along.
        put_back_files
        fail "cannot install $failed: what was replaced before it was put back"
    fi
done <"$plan"

if staged; then
    trap - HUP INT TERM
    echo "Installed into $root; systemd was left alone."
    exit 0
fi

# Whether the API answers where its unit has it listen. Without a program to
# ask with, a service that stays up has to do.
listen=$(sed -n 's/.*--listen[ =]\([^ \\]*\).*/\1/p' "$unit_dir/pingbb-api.service" | head -n 1)
healthy() {
    systemctl is-active --quiet pingbb-api.service || return 1
    [ -n "$listen" ] || return 0
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --max-time 3 --output /dev/null "http://$listen/healthz"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --timeout 3 --output-document /dev/null "http://$listen/healthz"
    fi
}
answers() {
    waited=0
    while [ "$waited" -lt "$PATIENCE" ]; do
        sleep 1
        waited=$((waited + 1))
        if healthy; then
            return 0
        fi
    done
    return 1
}

put_back() {
    put_back_files
    systemctl daemon-reload
    systemctl restart pingbb-api.service || true
}

reloaded=true
systemctl daemon-reload
if ! systemctl restart pingbb-api.service || ! answers; then
    echo "The new API does not answer. Its last lines:" >&2
    namespace=$(systemctl show --property LogNamespace --value pingbb-api.service 2>/dev/null || true)
    journalctl ${namespace:+--namespace "$namespace"} --unit pingbb-api.service --lines 10 --no-pager --output cat 2>/dev/null |
        sed 's/^/    /' >&2 || true
    put_back
    if answers; then
        fail "$new_version did not start: $old_version was put back and is running"
    fi
    fail "$new_version did not start, and $old_version, put back, does not answer either"
fi
# From here on the update stands.
trap - HUP INT TERM

# A timer whose unit changed goes by the old one until it is started again.
for timer in pingbb-backup.timer pingbb-geoip-update.timer; do
    if grep -q "/$timer	" "$plan" && systemctl is-enabled --quiet "$timer" 2>/dev/null; then
        systemctl restart "$timer"
    fi
done

echo "The API is updated and answers: $new_version"
probe="$root/usr/local/bin/pingbb-probe"
if [ -x "$probe" ]; then
    echo "The probe on this machine is $("$probe" --version 2>/dev/null || echo unknown); install-probe.sh updates it."
fi
