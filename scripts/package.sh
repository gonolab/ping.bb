#!/bin/sh
# Packs the release binaries into the archive a release carries.
#
#   scripts/package.sh <directory with the binaries> <architecture> [output directory]
#
# Writes pingbb-linux-<architecture>.tar.gz, which unpacks into a directory of
# the same name with both binaries, the licenses, the README and deploy/.
# scripts/install-probe.sh installs a probe from such an archive.
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <directory with the binaries> <architecture> [output directory]" >&2
    exit 2
fi
binaries=$1
arch=$2
output=${3:-dist}
cd "$(dirname "$0")/.."

name="pingbb-linux-$arch"
for binary in pingbb-api pingbb-probe; do
    if [ ! -x "$binaries/$binary" ]; then
        echo "$0: $binaries/$binary is missing: build with 'cargo build --release' first" >&2
        exit 2
    fi
done

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
mkdir -p "$staging/$name" "$output"
cp "$binaries/pingbb-api" "$binaries/pingbb-probe" "$staging/$name/"
cp LICENSE-MIT LICENSE-APACHE README.md "$staging/$name/"
cp -R deploy "$staging/$name/deploy"
chmod 0755 "$staging/$name/pingbb-api" "$staging/$name/pingbb-probe"

# Owned by root in the archive, whoever built it.
if tar --version 2>/dev/null | grep -q GNU; then
    tar -czf "$output/$name.tar.gz" --owner=0 --group=0 --numeric-owner -C "$staging" "$name"
else
    tar -czf "$output/$name.tar.gz" --uid 0 --gid 0 --uname root --gname root -C "$staging" "$name"
fi
echo "$output/$name.tar.gz"
