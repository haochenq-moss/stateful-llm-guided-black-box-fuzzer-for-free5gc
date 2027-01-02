#!/usr/bin/env bash
# Runs on the experiment host (inside Slurm, systemd or tmux): starts the
# experiment, or resumes it. Call from the deployment directory.
set -euo pipefail

cd "${SLURM_SUBMIT_DIR:-$PWD}"
base=$PWD
# shellcheck disable=SC1091
source "$base/job.env"
export PATH="$GO_BIN:$PATH" GOTOOLCHAIN=local GOFLAGS=-mod=readonly
unset GOROOT
run_dir="$base/repo/whitebox/results/experiment/$EXPERIMENT_ID"
cd "$base/repo/whitebox"

if [ -f "$run_dir/experiment.json" ]; then
    arguments=(resume "$run_dir")
else
    read -r -a arms <<<"$ARMS"
    arguments=(run --arm "${arms[@]}" --repetitions "$REPETITIONS" --budget "$BUDGET"
        --window "$WINDOW" --seed-count "$SEED_COUNT" --label "$LABEL"
        --experiment-id "$EXPERIMENT_ID" --free5gc-root "$base/free5gc")
fi

echo "== $(date -Is) $(hostname) ${SLURM_JOB_ID:-} experiment.py ${arguments[0]}"
python3 -u experiment.py "${arguments[@]}" &
child=$!
# Slurm sends TERM before the time limit; the runner stops between steps.
trap 'kill -TERM "$child" 2>/dev/null || true' TERM INT
status=0
while true; do
    wait "$child" || true
    kill -0 "$child" 2>/dev/null || break
done
# A trapped signal can make wait report the signal instead of the child.
wait "$child" || status=$?
echo "== $(date -Is) exit status $status"

if [ "$status" = 75 ] && [ ! -f "$run_dir/STOP" ]; then
    if [ -n "${SLURM_JOB_ID:-}" ]; then
        # Out of walltime: queue the continuation.
        cd "$base" && ./submit.sh
        exit 0
    fi
    exit 75 # systemd restarts the unit
fi
[ "$status" = 75 ] && exit 0
exit "$status"
