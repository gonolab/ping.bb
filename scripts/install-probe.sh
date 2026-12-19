#!/bin/sh
# Installs the ping.bb probe on a Linux machine that runs systemd, or updates
# the one that is installed.
#
#   sudo sh install-probe.sh --api wss://api.example.com --token-file token.txt
#   sudo sh install-probe.sh --api wss://api.example.com --no-token
#
# It downloads the release for this machine's architecture, checks it against
# the release's checksums, and installs
#
#   /usr/local/bin/pingbb-probe
#   /etc/pingbb/probe-token                               the token, for root only
#   /etc/systemd/system/pingbb-probe.service
#   /etc/systemd/system/pingbb-probe.service.d/api.conf   where the API is
#
# then starts the service. Run again, it replaces the binary and the unit,
# keeps the token and the API's address unless it is given new ones, and
# restarts the service. `--uninstall` removes all of it.
#
# The token is the secret the API's operator gave you for this probe. It is
# read from a file, from the PINGBB_PROBE_TOKEN variable or, failing both,
# asked for on the terminal: not taken from the command line, where every
# user of the machine could see it.
#
# An API that takes probes from anyone needs no token: `--no-token` installs
# the probe without one. The token file is then empty, which is how the
# probe knows.
set -eu

REPOSITORY="gonolab/ping.bb"
# systemd 247 is the first that can hand a service a credential.
MIN_SYSTEMD=247

api=""
token_file=""
no_token=false
version="latest"
archive=""
verify=false
root=""
uninstall=false

usage() {
    cat <<'USAGE'
Usage: install-probe.sh --api <URL> [options]
       install-probe.sh --uninstall

  --api <URL>          Where the API is, e.g. wss://api.example.com. Needed
                       the first time; kept on an update.
  --token-file <FILE>  File holding the probe's token. Without it the token
                       comes from PINGBB_PROBE_TOKEN or is asked for.
  --no-token           Connect without a token, to an API that takes probes
                       from anyone. Forgets a token installed before.
  --version <TAG>      Release to install, e.g. v0.1.0 (default: the latest)
  --archive <FILE>     Install from this release archive and download nothing
  --verify             Also check that the archive was built by the project's
                       release workflow at GitHub. Needs the gh program
  --root <DIR>         Install into DIR instead of / and leave systemd alone,
                       to look at what would be installed
  --uninstall          Stop the probe and remove everything this installs
  -h, --help           Show this
USAGE
}

fail() {
    echo "install-probe: $*" >&2
    exit 1
}

# The value of an option, or a complaint that it is missing.
value() {
    [ "$#" -ge 2 ] || fail "$1 needs a value"
    printf '%s' "$2"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --api) api=$(value "$@"); shift 2 ;;
        --token-file) token_file=$(value "$@"); shift 2 ;;
        --no-token) no_token=true; shift ;;
        --version) version=$(value "$@"); shift 2 ;;
        --archive) archive=$(value "$@"); shift 2 ;;
        --verify) verify=true; shift ;;
        --root) root=$(value "$@"); shift 2 ;;
        --uninstall) uninstall=true; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option '$1'" ;;
    esac
done

root=${root%/}
binary="$root/usr/local/bin/pingbb-probe"
config_dir="$root/etc/pingbb"
token_path="$config_dir/probe-token"
unit="$root/etc/systemd/system/pingbb-probe.service"
dropin_dir="$unit.d"
dropin="$dropin_dir/api.conf"

# With --root nothing outside that directory is touched, so there is nothing
# to be root for and no service to manage.
staged() {
    [ -n "$root" ]
}

if ! staged; then
    [ "$(uname -s)" = Linux ] || fail "this installs a Linux service; on $(uname -s), build and run the probe by hand"
    [ "$(id -u)" -eq 0 ] || fail "run this as root, e.g. with sudo"
    command -v systemctl >/dev/null 2>&1 || fail "systemd is needed, and there is no systemctl here"
    systemd=$(systemctl --version | awk 'NR == 1 { print $2 }')
    case "$systemd" in
        '' | *[!0-9]*) fail "cannot tell which systemd this is" ;;
    esac
    [ "$systemd" -ge "$MIN_SYSTEMD" ] || fail "systemd $MIN_SYSTEMD or newer is needed, this is $systemd"
fi

if $uninstall; then
    if ! staged; then
        systemctl disable --now pingbb-probe.service >/dev/null 2>&1 || true
    fi
    rm -f "$binary" "$token_path" "$unit" "$dropin"
    rmdir "$dropin_dir" 2>/dev/null || true
    # Only if nothing else is kept there, such as an API's configuration.
    rmdir "$config_dir" 2>/dev/null || true
    if ! staged; then
        systemctl daemon-reload
    fi
    echo "The probe is removed."
    exit 0
fi

case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) fail "there is no release for $(uname -m): build the probe from source" ;;
esac
name="pingbb-linux-$arch"

# --- What to install it with ------------------------------------------------

if [ -n "$api" ]; then
    # The address ends up in a systemd unit, where quotes, spaces, '%' and
    # '$' all mean something.
    case "$api" in
        *[!A-Za-z0-9.:/_\[\]-]*) fail "'$api' does not look like an API address" ;;
        wss://?* | ws://?*) ;;
        *) fail "the API address must start with wss:// (or ws://)" ;;
    esac
elif [ ! -f "$dropin" ]; then
    fail "say where the API is with --api wss://..."
fi

token=""
if $no_token; then
    [ -z "$token_file" ] || fail "--no-token and --token-file contradict each other"
elif [ -n "$token_file" ]; then
    [ -r "$token_file" ] || fail "cannot read $token_file"
    token=$(cat "$token_file")
elif [ -n "${PINGBB_PROBE_TOKEN:-}" ]; then
    token=$PINGBB_PROBE_TOKEN
elif [ ! -f "$token_path" ]; then
    # Not from standard input, which may be this script itself. Opening the
    # terminal is the only way to tell whether there is one.
    if (: </dev/tty) 2>/dev/null; then
        printf 'Token of this probe: ' >/dev/tty
        trap 'stty echo </dev/tty; exit 130' INT
        stty -echo </dev/tty
        IFS= read -r token </dev/tty || true
        stty echo </dev/tty
        trap - INT
        echo >/dev/tty
    else
        fail "give the probe's token with --token-file or in PINGBB_PROBE_TOKEN"
    fi
fi
if $no_token; then
    :
elif [ -n "$token_file$token" ] || [ ! -f "$token_path" ]; then
    case "$token" in
        '') fail "the token is empty" ;;
        *[!A-Za-z0-9._~+/=-]*) fail "the token has characters no token has: is it the right file?" ;;
    esac
fi

# --- The release ------------------------------------------------------------

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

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

tar -xzf "$archive" -C "$work" "$name/pingbb-probe" "$name/deploy/pingbb-probe.service" ||
    fail "$archive is not a release archive for $arch"
new_binary="$work/$name/pingbb-probe"
new_unit="$work/$name/deploy/pingbb-probe.service"
# The wrong architecture or a broken download shows here, not in the journal
# of a service that keeps failing.
if ! staged; then
    "$new_binary" --version >/dev/null || fail "the downloaded probe does not run on this machine"
fi

# --- Installing -------------------------------------------------------------

mkdir -p "$(dirname "$binary")" "$config_dir" "$dropin_dir"

# Moved into place, so that a probe that is running keeps the file it started
# from until it is restarted.
install -m 0755 "$new_binary" "$binary.new"
mv -f "$binary.new" "$binary"
install -m 0644 "$new_unit" "$unit"

if [ -n "$api" ]; then
    printf '[Service]\nEnvironment=PINGBB_API=%s\n' "$api" >"$dropin.new"
    chmod 0644 "$dropin.new"
    mv -f "$dropin.new" "$dropin"
fi

if $no_token; then
    # Empty, which the probe reads as having no token. The file has to be
    # there for the unit to hand it over.
    (umask 077 && : >"$token_path.new")
    mv -f "$token_path.new" "$token_path"
elif [ -n "$token" ]; then
    # Created unreadable to others before the token goes in.
    (umask 077 && printf '%s\n' "$token" >"$token_path.new")
    mv -f "$token_path.new" "$token_path"
fi

if staged; then
    echo "Installed into $root; systemd was left alone."
    exit 0
fi

systemctl daemon-reload
systemctl enable pingbb-probe.service >/dev/null 2>&1
systemctl restart pingbb-probe.service

# A probe that cannot reach the API or whose token is refused keeps running
# and retrying, so being active says little. Its log says the rest.
sleep 3
echo
if systemctl is-active --quiet pingbb-probe.service; then
    echo "The probe is installed and running: $("$binary" --version)"
else
    echo "The probe is installed, but its service is not running."
fi
# A unit that was given a journal of its own, as deploy/README.md shows for
# the log's retention, is not in the one journalctl reads by default.
namespace=$(systemctl show --property LogNamespace --value pingbb-probe.service 2>/dev/null || true)
echo "Its last lines:"
echo
journalctl ${namespace:+--namespace "$namespace"} --unit pingbb-probe.service --lines 5 --no-pager --output cat 2>/dev/null |
    sed 's/^/    /' || true
echo
echo "More with: journalctl ${namespace:+--namespace $namespace }-u pingbb-probe -f"
