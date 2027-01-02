#!/usr/bin/env bash
# Check the remote host, copy the experiment to it and verify it there:
# sources, pins, Go modules, harness tests and the API configuration.
source "$(dirname "$0")/remote_common.sh"
require_access

echo "== host"
remote <<'EOF'
uname -srm; . /etc/os-release; echo "$PRETTY_NAME"; echo "cpus $(nproc)"; free -h | sed -n 2p
df -h . | tail -1
python3 -c 'import sys; print("python", sys.version.split()[0]); sys.exit(sys.version_info < (3, 8))'
for tool in git rsync tar; do command -v $tool >/dev/null || { echo "missing $tool" >&2; exit 5; }; done
mkdir -p logs modules
EOF

go_version=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["go_version"])' "$REPO/whitebox/pins.json")
echo "== Go $go_version"
remote <<EOF
if ! { command -v go && go version | grep -q "$go_version "; } >/dev/null 2>&1 \
    && ! toolchain/go/bin/go version 2>/dev/null | grep -q "$go_version "; then
    mkdir -p toolchain && cd toolchain
    if curl -fsSLO "https://go.dev/dl/$go_version.linux-amd64.tar.gz"; then
        tar xzf "$go_version.linux-amd64.tar.gz" && rm "$go_version.linux-amd64.tar.gz"
    else
        echo "cannot download Go; copying the local toolchain" >&2
    fi
fi
EOF
if ! remote <<EOF
{ command -v go && go version | grep -q "$go_version "; } >/dev/null 2>&1 \
    || toolchain/go/bin/go version | grep -q "$go_version "
EOF
then
    remote <<<'mkdir -p toolchain/go'
    push /usr/local/go/ toolchain/go/
fi

echo "== sources"
if [ ! -d "$REPO/.work/free5gc" ]; then
    "$REPO/scripts/make_snapshot.sh" "${FREE5GC_ROOT:-$HOME/free5gc}" "$REPO/.work/free5gc"
fi
if [ ! -f "$REPO/whitebox/results/graph-v2/amf-vta.json" ]; then
    echo "Run: cd whitebox && python3 rank.py --free5gc-root ../.work/free5gc --output-dir results/graph-v2" >&2
    exit 5
fi
remote <<<'mkdir -p repo/whitebox/results/graph-v2 free5gc'
push "$REPO/" repo/ --delete --exclude /.env --exclude /.work --exclude /.venv \
    --exclude '__pycache__' --exclude /whitebox/results
push "$REPO/whitebox/results/graph-v2/" repo/whitebox/results/graph-v2/
push "$REPO/.work/free5gc/" free5gc/ --delete
push "$REPO/scripts/remote_job.sh" remote_job.sh
if [ "${COPY_ENV:-0}" = 1 ]; then
    push "$REPO/.env" repo/.env --chmod=F600
fi

echo "== job settings"
remote <<EOF
go_bin=\$(command -v go >/dev/null && go version | grep -q "$go_version " && dirname "\$(command -v go)" || echo "\$PWD/toolchain/go/bin")
cat >job.env <<SETTINGS
GO_BIN=\$go_bin
EXPERIMENT_ID=$(printf %q "$EXPERIMENT_ID")
ARMS=$(printf %q "${ARMS:-all}")
REPETITIONS=${REPETITIONS:-3}
BUDGET=${BUDGET:-900}
WINDOW=${WINDOW:-30}
SEED_COUNT=${SEED_COUNT:-8}
LABEL=$(printf %q "${LABEL:-pilot}")
SETTINGS
EOF

echo "== Go modules"
# Fetch from the module proxy (go.sum verifies); otherwise copy the local cache.
if ! remote <<'EOF'
source job.env; export PATH="$GO_BIN:$PATH" GOTOOLCHAIN=local
for module in free5gc/NFs/amf free5gc/NFs/smf repo/whitebox repo/whitebox/callgraph; do
    (cd $module && GOFLAGS=-mod=readonly go mod download)
done
EOF
then
    echo "module proxy unreachable; copying the local module download cache" >&2
    push "$(cd "$REPO" && go env GOMODCACHE)/cache/download/" modules/
    remote <<'EOF'
source job.env; export PATH="$GO_BIN:$PATH" GOTOOLCHAIN=local
base=$PWD
for module in free5gc/NFs/amf free5gc/NFs/smf repo/whitebox repo/whitebox/callgraph; do
    (cd $module && GOPROXY="file://$base/modules" GOSUMDB=off GOFLAGS=-mod=readonly go mod download)
done
EOF
fi

echo "== verify"
compute <<'EOF'
source job.env; export PATH="$GO_BIN:$PATH" GOTOOLCHAIN=local
hostname; nproc
go version
echo "free5gc $(git -C free5gc rev-parse HEAD)"
echo "amf $(git -C free5gc/NFs/amf rev-parse HEAD)"
echo "repository $(git -C repo rev-parse HEAD) ($(git -C repo status --porcelain | wc -l) changed files)"
cd repo/whitebox
python3 - <<'PY'
import llm
try:
    print("LLM settings present:", llm.load_config().public())
except llm.LLMError as error:
    print("LLM not configured:", error)
PY
python3 campaign.py test-amf --free5gc-root ../../free5gc >../../logs/harness-tests.log 2>&1 \
    || { tail -30 ../../logs/harness-tests.log; exit 6; }
grep -E '^(ok|PASS|FAIL)' ../../logs/harness-tests.log | tail -2
EOF
echo "deployed to $REMOTE_HOST:$REMOTE_DIR"
