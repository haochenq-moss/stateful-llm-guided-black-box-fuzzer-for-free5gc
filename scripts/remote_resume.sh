#!/usr/bin/env bash
# Continue a stopped or interrupted experiment; finished arms are not rerun.
source "$(dirname "$0")/remote_common.sh"
require_access
remote <<'EOF'
rm -f "repo/whitebox/results/experiment/$EXPERIMENT_ID/STOP"
case $(cat backend) in
slurm)
    if squeue -h -j "$(cat job.id)" 2>/dev/null | grep -q .; then
        echo "job $(cat job.id) is still queued or running"; exit 0
    fi ;;
systemd) systemctl --user reset-failed nasfuzz.service 2>/dev/null || true ;;
tmux) tmux has-session -t nasfuzz 2>/dev/null && { echo "still running"; exit 0; } ;;
esac
./submit.sh
EOF
