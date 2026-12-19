#!/bin/sh
# Updates the ping.bb probes on many machines at once, from the machine of
# whoever runs them. Each probe was installed with install-probe.sh, and is
# updated by running that script again over SSH.
#
#   sh update-probes.sh probes.txt
#   sh update-probes.sh --version v0.2.1 --identity ~/.ssh/probes probes.txt
#   sh update-probes.sh --check probes.txt
#
# The file names one machine per line, as ssh takes it, optionally followed
# by the port and by `offline` for a machine that does not reach GitHub:
#
#   root@tokyo-1.example
#   root@192.0.2.7 port=2222
#   root@198.51.100.9 offline    # the release is copied to it from here
#
# The first machine is updated alone: if that fails, the others are left as
# they are. The rest follow several at a time. A probe keeps its token and
# the address of its API, and is away for a few seconds while it restarts.
# Without --version the latest release is looked up once, here, and every
# machine is given that one: a release published halfway through does not
# leave the machines on two versions.
#
# What a machine answers is shown in plain ASCII, whatever it sent: a
# machine that somebody else got into does not get to write to this
# terminal in its own colors, or to move what is already on it.
#
# SSH has to get in without asking: with a key the agent holds, or one named
# with --identity. Each machine is logged in to as the user the line names,
# who must be root.
set -eu

REPOSITORY="gonolab/ping.bb"

version="latest"
identity=""
jobs=8
check=false
verify=false
api=""
hosts=""

usage() {
    cat <<'USAGE'
Usage: update-probes.sh [options] <FILE>

  <FILE>              The machines, one per line: an ssh destination, then
                      optionally 'port=<N>' and 'offline'
  --version <TAG>     Release to install, e.g. v0.2.1 (default: the latest)
  --identity <FILE>   Private key to log in with (default: what ssh uses)
  --jobs <N>          Machines updated at once after the first (default: 8)
  --check             Say what each machine runs, and change nothing
  --verify            Download the release here, check that it was built by
                      the project's release workflow at GitHub, and copy it
                      to every machine. Needs the gh program on this machine
  --api <URL>         Afterwards, count the probes this API lists by version,
                      e.g. https://api.example.com. It has to take requests
                      without a token
  -h, --help          Show this
USAGE
}

fail() {
    echo "update-probes: $*" >&2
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
        --identity) identity=$(value "$@"); shift 2 ;;
        --jobs) jobs=$(value "$@"); shift 2 ;;
        --check) check=true; shift ;;
        --verify) verify=true; shift ;;
        --api) api=$(value "$@"); shift 2 ;;
        -h | --help) usage; exit 0 ;;
        -*) usage >&2; fail "unknown option '$1'" ;;
        *)
            [ -z "$hosts" ] || fail "one file of machines, not '$hosts' and '$1'"
            hosts=$1
            shift
            ;;
    esac
done

[ -n "$hosts" ] || { usage >&2; fail "say which machines, in a file"; }
[ -r "$hosts" ] || fail "cannot read $hosts"
case "$version" in
    latest) base="https://github.com/$REPOSITORY/releases/latest/download" ;;
    *[!A-Za-z0-9._-]*) fail "'$version' is not the name of a release" ;;
    *) base="https://github.com/$REPOSITORY/releases/download/$version" ;;
esac
case "$jobs" in
    '' | *[!0-9]* | 0) fail "--jobs takes a number of machines, at least 1" ;;
esac
[ -z "$identity" ] || [ -r "$identity" ] || fail "cannot read $identity"
case "$api" in
    '' | https://?* | http://?*) api=${api%/} ;;
    *) fail "the API address must start with https:// (or http://)" ;;
esac
installer="$(dirname "$0")/install-probe.sh"
[ -r "$installer" ] || fail "install-probe.sh is not next to this script"
command -v ssh >/dev/null 2>&1 || fail "ssh is needed"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# --- The machines -----------------------------------------------------------

# One line for each: a number, where to log in, the port and whether the
# release has to be brought to it.
machines="$work/machines"
: >"$machines"
count=0
line_number=0
while IFS= read -r line || [ -n "$line" ]; do
    line_number=$((line_number + 1))
    line=${line%%#*}
    # shellcheck disable=SC2086 # split into words on purpose
    set -- $line
    [ "$#" -gt 0 ] || continue
    destination=$1
    shift
    # ssh would take a name that starts with a dash for an option.
    case "$destination" in
        -* | *[!A-Za-z0-9@._:\[\]-]*) fail "$hosts, line $line_number: '$destination' is not a machine to log in to" ;;
    esac
    port=22
    offline=no
    for word in "$@"; do
        case "$word" in
            offline) offline=yes ;;
            port=*)
                port=${word#port=}
                case "$port" in
                    '' | *[!0-9]*) fail "$hosts, line $line_number: '$word' names no port" ;;
                esac
                ;;
            *) fail "$hosts, line $line_number: '$word' is neither 'port=<N>' nor 'offline'" ;;
        esac
    done
    count=$((count + 1))
    echo "$count $destination $port $offline" >>"$machines"
done <"$hosts"
[ "$count" -gt 0 ] || fail "$hosts names no machine"

# What a machine sent, as it is safe to show: every byte that is not a
# printable ASCII character, a tab or the end of a line becomes a question
# mark. That takes the escape sequences a terminal obeys, in all their
# encodings, and the letters of other alphabets with them.
plain() {
    LC_ALL=C tr -c '\11\12\40-\176' '?'
}

# Runs a command on a machine. What it reads is this function's input.
on() {
    destination=$1
    port=$2
    shift 2
    if [ -n "$identity" ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=20 -p "$port" -i "$identity" -o IdentitiesOnly=yes "$destination" "$@"
    else
        ssh -o BatchMode=yes -o ConnectTimeout=20 -p "$port" "$destination" "$@"
    fi
}

# Starts `$1 <number> <destination> <port> <offline>` for every machine whose
# number is listed in the file $2, $jobs at a time, and waits for them all.
# Each writes $work/<number>.$1 and nothing else.
each() {
    running=0
    while read -r number destination port offline; do
        grep -q -x "$number" "$2" || continue
        "$1" "$number" "$destination" "$port" "$offline" 2>&1 </dev/null | plain >"$work/$number.$1" &
        running=$((running + 1))
        if [ "$running" -ge "$jobs" ]; then
            wait
            running=0
        fi
    done <"$machines"
    wait
}

# What a line `name=value` of a machine's report says, or nothing.
said() {
    sed -n "s/^$2=//p" "$work/$1" 2>/dev/null | head -n 1
}

# --- What each machine runs -------------------------------------------------

# Neither of the two commands sent to a machine may hold a single quote: they
# travel inside a pair of them.
LOOK='
if [ -x /usr/local/bin/pingbb-probe ] && [ -f /etc/systemd/system/pingbb-probe.service.d/api.conf ]; then
    echo installed=yes
    echo "version=$(/usr/local/bin/pingbb-probe --version 2>/dev/null)"
    echo "active=$(systemctl is-active pingbb-probe.service 2>/dev/null)"
else
    echo installed=no
fi
echo "arch=$(uname -m)"
echo "user=$(id -u)"
'

look() {
    on "$2" "$3" "sh -c '$LOOK'" || echo "failed=yes"
}

cut -d ' ' -f 1 "$machines" >"$work/all"
echo "Asking $count machines what they run ..."
each look "$work/all"

# The machines that can be updated, by number.
: >"$work/ready"
problems=0
echo
while read -r number destination port offline; do
    report="$number.look"
    if [ "$(said "$report" failed)" = yes ] || [ -z "$(said "$report" installed)" ]; then
        state="cannot log in: $(grep -v '^[a-z]*=' "$work/$report" | tail -n 1)"
        problems=$((problems + 1))
    elif [ "$(said "$report" installed)" != yes ]; then
        state="no probe installed by install-probe.sh"
        problems=$((problems + 1))
    elif [ "$(said "$report" user)" != 0 ]; then
        state="logged in, but not as root"
        problems=$((problems + 1))
    else
        state="$(said "$report" version), $(said "$report" active)"
        [ "$offline" = no ] || state="$state, offline"
        echo "$number" >>"$work/ready"
    fi
    printf '  %-32s %s\n' "$destination" "$state"
done <"$machines"
echo

if $check; then
    echo "Nothing was changed."
    [ "$problems" -eq 0 ] || exit 1
    exit 0
fi
[ -s "$work/ready" ] || fail "none of the machines can be updated"

# --- What is sent to them ---------------------------------------------------

download() {
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --output "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --https-only --output-document "$2" "$1"
    else
        fail "curl or wget is needed to download the release"
    fi
}

checksum() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{ print $1 }'
    else
        fail "sha256sum or shasum is needed to check the download"
    fi
}

# An API may be a plain http:// one on a private network, which `download`
# refuses.
list_probes() {
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --max-time 20 --output "$2" "$1"
    else
        wget --quiet --timeout 20 --output-document "$2" "$1"
    fi
}

# The latest release is named by where its page leads to. Asked once, so
# that every machine installs the same one.
latest_release() {
    page="https://github.com/$REPOSITORY/releases/latest"
    if command -v curl >/dev/null 2>&1; then
        leads_to=$(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
            --max-time 30 --output /dev/null --write-out '%{url_effective}' "$page") || return 1
    elif command -v wget >/dev/null 2>&1; then
        leads_to=$(wget --quiet --https-only --server-response --spider "$page" 2>&1 |
            sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r') || return 1
    else
        fail "curl or wget is needed to look up the latest release"
    fi
    case "$leads_to" in
        */releases/tag/?*) printf '%s' "${leads_to##*/}" ;;
        *) return 1 ;;
    esac
}

if [ "$version" = latest ]; then
    version=$(latest_release) ||
        fail "cannot find out which release is the latest: name one with --version"
    case "$version" in
        *[!A-Za-z0-9._-]*) fail "'$version' is not the name of a release: name one with --version" ;;
    esac
    base="https://github.com/$REPOSITORY/releases/download/$version"
    echo "The latest release is $version."
fi

# Checks that an archive was built by this repository's release workflow on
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
        fail "GitHub does not vouch for $2 as a build of $REPOSITORY: nothing was installed"
    }
    echo "GitHub vouches for $2 as a build of $REPOSITORY's release workflow."
}

# A machine gets a directory: the installer, and for one that is offline the
# release for its architecture, checked here as the installer would check it
# there. With --verify every machine counts as offline: what was checked
# here is what they install.
mkdir "$work/online"
cp "$installer" "$work/online/install-probe.sh"
while read -r number destination port offline; do
    grep -q -x "$number" "$work/ready" || continue
    [ "$offline" = yes ] || $verify || continue
    case "$(said "$number.look" arch)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) fail "$destination: there is no release for $(said "$number.look" arch)" ;;
    esac
    [ ! -d "$work/offline-$arch" ] || continue
    mkdir "$work/offline-$arch"
    cp "$installer" "$work/offline-$arch/install-probe.sh"
    name="pingbb-linux-$arch.tar.gz"
    echo "Downloading $name ($version) to copy it to the machines ..."
    download "$base/$name" "$work/offline-$arch/release.tar.gz" || fail "cannot download $base/$name"
    [ -f "$work/SHA256SUMS" ] || download "$base/SHA256SUMS" "$work/SHA256SUMS" ||
        fail "cannot download the checksums of the release"
    expected=$(awk -v file="$name" '$2 == file || $2 == "*" file { print $1 }' "$work/SHA256SUMS")
    [ -n "$expected" ] || fail "the release lists no checksum for $name"
    [ "$expected" = "$(checksum "$work/offline-$arch/release.tar.gz")" ] ||
        fail "the download of $name does not match its checksum: nothing was installed"
    if $verify; then
        verify_provenance "$work/offline-$arch/release.tar.gz" "$name"
    fi
done <"$machines"

# --- Updating ---------------------------------------------------------------

# How this machine's tar is told to write root as the owner of what it packs.
if tar --version 2>/dev/null | grep -q GNU; then
    AS_ROOT="--owner=0 --group=0 --numeric-owner"
else
    AS_ROOT="--uid 0 --gid 0 --uname root --gname root"
fi

UPDATE='
set -eu
dir=$(mktemp -d)
trap "rm -rf \"$dir\"" EXIT
# Owned by root here, whoever the archive says the files belonged to.
tar -xof - -C "$dir"
if [ -f "$dir/release.tar.gz" ]; then
    set -- --archive "$dir/release.tar.gz"
else
    set -- --version "$1"
fi
if sh "$dir/install-probe.sh" "$@" >"$dir/output" 2>&1; then
    echo installed=yes
else
    cat "$dir/output"
fi
echo "version=$(/usr/local/bin/pingbb-probe --version 2>/dev/null)"
echo "active=$(systemctl is-active pingbb-probe.service 2>/dev/null)"
'

update() {
    files="$work/online"
    if [ "$4" = yes ] || $verify; then
        case "$(said "$1.look" arch)" in
            x86_64 | amd64) files="$work/offline-x86_64" ;;
            *) files="$work/offline-aarch64" ;;
        esac
    fi
    members=install-probe.sh
    [ ! -f "$files/release.tar.gz" ] || members="$members release.tar.gz"
    # In the oldest format there is, which every tar reads, and without the
    # files macOS adds to an archive. The files are named, not their
    # directory, and are root's in the archive: unpacking as root would
    # otherwise hand the directory the installer runs from, and the
    # installer, to whoever has this machine's user ID over there.
    # shellcheck disable=SC2086 # split into words on purpose
    COPYFILE_DISABLE=1 tar -cf - --format ustar $AS_ROOT -C "$files" $members |
        on "$2" "$3" "sh -c '$UPDATE' sh $version" || echo "failed=yes"
}

# Whether a machine's update went through, and a line saying how.
failures=0
result() {
    report="$1.update"
    before=$(said "$1.look" version)
    after=$(said "$report" version)
    if [ "$(said "$report" installed)" = yes ] && [ "$(said "$report" active)" = active ]; then
        printf '  %-32s %s -> %s\n' "$2" "${before##* }" "${after##* }"
        return 0
    fi
    failures=$((failures + 1))
    printf '  %-32s FAILED, now %s, %s\n' "$2" "${after:-unknown}" "$(said "$report" active)"
    grep -v '^[a-z]*=' "$work/$report" | tail -n 8 | sed 's/^/      /'
    return 1
}

first=$(head -n 1 "$work/ready")
echo "$first" >"$work/first"
grep -v -x "$first" "$work/ready" >"$work/rest" || true
others=$(wc -l <"$work/rest" | tr -d ' ')

echo "Updating the first machine ..."
each update "$work/first"
while read -r number destination port offline; do
    [ "$number" = "$first" ] || continue
    result "$number" "$destination" ||
        fail "the first machine did not take the update: the other $others were left as they are"
done <"$machines"

if [ "$others" -gt 0 ]; then
    echo "Updating the other $others ..."
    each update "$work/rest"
    while read -r number destination port offline; do
        grep -q -x "$number" "$work/rest" || continue
        result "$number" "$destination" || true
    done <"$machines"
fi
echo

if [ -n "$api" ]; then
    # A probe is back at its API a few seconds after it started.
    sleep 5
    if list_probes "$api/v1/probes" "$work/probes"; then
        echo "The probes $api lists, by version:"
        # A probe names its own version, so that is not trusted either.
        plain <"$work/probes" | grep -o '"version":"[^"]*"' | cut -d '"' -f 4 | sort | uniq -c | sed 's/^/  /'
    else
        echo "Could not ask $api for its probes."
    fi
    echo
fi

updated=$(($(wc -l <"$work/ready") - failures))
echo "$updated updated, $failures failed, $problems left alone."
[ "$failures" -eq 0 ] && [ "$problems" -eq 0 ] || exit 1
