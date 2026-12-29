#!/bin/sh
set -eu

cd "$(dirname "$0")"

export GOPROXY=off
export GOSUMDB=off
export GOTOOLCHAIN=local
export GOWORK=off

go test -count=1 -v \
	-run '^Test(ValidSeeds|DecoderKnownVectors|DecoderVectorRoundTrip|DecoderRejectsEmptyInput|EncodeMatchesUpstreamIdentityVector|EncodeSupportedMessages|EncodeRejectsBadFields|CorpusBytes)$' \
	. ./nastool

PYTHONDONTWRITEBYTECODE=1 exec python3 campaign.py test-patched
