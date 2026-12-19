#!/usr/bin/env bash
#
# End-to-end check on one machine: starts an API and a probe from built
# binaries, runs one measurement of each kind against this machine, and fails
# unless every one of them finishes with a sensible result.
#
# The unit tests accept a machine that may not send ICMP at all; this script
# does not, so it is what shows that the probe really works where it is run.
# On Linux, traceroute and MTR need CAP_NET_RAW (see "Permissions" in the
# README):
#
#     sudo setcap cap_net_raw+ep target/debug/pingbb-probe
#
# Usage: scripts/smoke.sh [DIRECTORY]
#
# DIRECTORY holds pingbb-api and pingbb-probe (default: target/debug).
# SMOKE_PORT picks the port the API listens on (default: 18480).
#
# DNS is left out: it needs a resolver, and this check stays on the machine.
# Needs curl and jq.

set -euo pipefail

bin=${1:-target/debug}
port=${SMOKE_PORT:-18480}
base="http://127.0.0.1:$port"

for tool in curl jq; do
    command -v "$tool" > /dev/null || { echo "smoke: $tool is not installed" >&2; exit 2; }
done
for binary in pingbb-api pingbb-probe; do
    [ -x "$bin/$binary" ] || { echo "smoke: $bin/$binary not found; build it first" >&2; exit 2; }
done

logs=$(mktemp -d)
api=
probe=

cleanup() {
    status=$?
    # Stop only what this script started.
    [ -z "$probe" ] || kill "$probe" 2> /dev/null || true
    [ -z "$api" ] || kill "$api" 2> /dev/null || true
    wait 2> /dev/null || true
    if [ "$status" -ne 0 ]; then
        for log in api probe; do
            [ -f "$logs/$log.log" ] || continue
            echo "--- $log log" >&2
            cat "$logs/$log.log" >&2
        done
    fi
    rm -rf "$logs"
    exit "$status"
}
trap cleanup EXIT

fail() {
    echo "smoke: $*" >&2
    exit 1
}

"$bin/pingbb-api" --no-auth --listen "127.0.0.1:$port" > "$logs/api.log" 2>&1 &
api=$!
"$bin/pingbb-probe" run --api "ws://127.0.0.1:$port" --allow-private > "$logs/probe.log" 2>&1 &
probe=$!

# The probe retries until the API is up, so one wait covers both.
connected=0
for _ in $(seq 1 50); do
    kill -0 "$api" 2> /dev/null || fail "the API stopped; is port $port taken?"
    connected=$(curl -fsS "$base/v1/probes" 2> /dev/null | jq 'length' 2> /dev/null || echo 0)
    [ "$connected" = 1 ] && break
    sleep 0.2
done
[ "$connected" = 1 ] || fail "the probe did not connect to the API"

# measure NAME REQUEST CHECK
#
# Creates a measurement and waits for it. CHECK is a jq filter over the one
# probe's result that says whether the measurement saw what it should.
measure() {
    name=$1
    request=$2
    check=$3

    created=$(curl -fsS -X POST "$base/v1/measurements" \
        -H 'content-type: application/json' -d "$request") \
        || fail "$name: the API refused the request"
    id=$(jq -r '.id' <<< "$created")

    measurement=
    for _ in $(seq 1 150); do
        measurement=$(curl -fsS "$base/v1/measurements/$id")
        [ "$(jq -r '.status' <<< "$measurement")" != inProgress ] && break
        sleep 0.2
    done

    test_status=$(jq -r '.results[0].status' <<< "$measurement")
    if [ "$test_status" != finished ]; then
        fail "$name: $test_status: $(jq -c '.results[0]' <<< "$measurement")"
    fi
    if ! jq -e ".results[0].result | $check" <<< "$measurement" > /dev/null; then
        fail "$name: unexpected result: $(jq -c '.results[0].result' <<< "$measurement")"
    fi
    echo "ok  $name"
}

measure ping \
    '{"type":"ping","target":"127.0.0.1","packets":3,"intervalMs":200}' \
    '.stats.received == 3 and (.packets | all(.ttl != null))'

measure traceroute \
    '{"type":"traceroute","target":"127.0.0.1"}' \
    '.reached and (.hops | length == 1) and (.hops[0].probes | all(.status == "reply"))'

measure mtr \
    '{"type":"mtr","target":"127.0.0.1","packets":3}' \
    '.reached and (.hops | length == 1) and .hops[0].stats.received == 3'

# The answers to UDP and TCP packets are read from a raw socket, which the
# capability gives on Linux and only root has elsewhere.
if [[ $(uname -s) == Linux || $EUID -eq 0 ]]; then
    measure 'traceroute over UDP' \
        '{"type":"traceroute","target":"127.0.0.1","protocol":"udp"}' \
        '.reached and (.hops | length == 1) and (.hops[0].probes | all(.status == "reply"))'

    # The API listens on this port, so the connections are accepted.
    measure 'traceroute over TCP' \
        "{\"type\":\"traceroute\",\"target\":\"127.0.0.1\",\"protocol\":\"tcp\",\"port\":$port}" \
        '.reached and (.hops | length == 1) and (.hops[0].probes | all(.status == "reply"))'

    # Nothing listens on port 2, so they are refused, which is an answer too.
    measure 'mtr over TCP' \
        '{"type":"mtr","target":"127.0.0.1","packets":3,"protocol":"tcp","port":2}' \
        '.reached and (.hops | length == 1) and .hops[0].stats.received == 3'
else
    echo "--  traceroute over UDP and TCP: skipped, they need root on this system"
fi

# The API's own web page is the one HTTP server known to be running here.
measure http \
    "{\"type\":\"http\",\"target\":\"127.0.0.1\",\"protocol\":\"http\",\"port\":$port}" \
    '.status == 200'

echo "smoke: all measurements finished"
