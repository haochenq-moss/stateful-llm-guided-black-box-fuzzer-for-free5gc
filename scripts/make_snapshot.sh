#!/usr/bin/env bash
# Make an isolated, portable copy of the pinned free5GC sources (superproject
# commit, AMF, SMF and config) without touching the source checkout.
#   scripts/make_snapshot.sh SOURCE_FREE5GC DESTINATION
set -euo pipefail

source_root=$(cd "$1" && pwd)
destination=$2
repo=$(cd "$(dirname "$0")/.." && pwd)
pin() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$repo/whitebox/pins.json" "$1"; }

fetch() { # source_repository destination_directory commit
    git init -q "$2"
    git -C "$2" fetch -q --depth 1 \
        --upload-pack='git -c uploadpack.allowAnySHA1InWant=true upload-pack' \
        "file://$1" "$3"
}

if [ -e "$destination" ]; then
    echo "$destination already exists; delete it to rebuild" >&2
    exit 1
fi
fetch "$source_root" "$destination" "$(pin free5gc_commit)"
git -C "$destination" sparse-checkout init --cone
git -C "$destination" sparse-checkout set config
git -C "$destination" checkout -q --detach FETCH_HEAD
for nf in amf smf; do
    rm -rf "$destination/NFs/$nf"
    fetch "$source_root/NFs/$nf" "$destination/NFs/$nf" "$(pin ${nf}_commit)"
    git -C "$destination/NFs/$nf" checkout -q --detach FETCH_HEAD
done
echo "snapshot ready: $destination"
