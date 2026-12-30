#!/bin/sh
set -eu

cd "$(dirname "$0")"

# Non-interactive shells often skip the profile that puts Go on PATH.
command -v go >/dev/null 2>&1 || PATH="$PATH:${GOROOT:-/usr/local/go}/bin"
export PATH

export GOPROXY=off
export GOSUMDB=off
export GOTOOLCHAIN=local
export GOWORK=off

go test -count=1 -v \
	-run '^Test(ValidSeeds|DecoderKnownVectors|DecoderVectorRoundTrip|DecoderRejectsEmptyInput|EncodeMatchesUpstreamIdentityVector|EncodeSupportedMessages|EncodeRejectsBadFields|CorpusBytes)$' \
	. ./nastool

(cd callgraph && go test -count=1 -v ./...)

PYTHONDONTWRITEBYTECODE=1 python3 campaign.py test-amf
PYTHONDONTWRITEBYTECODE=1 exec python3 campaign.py test-patched
