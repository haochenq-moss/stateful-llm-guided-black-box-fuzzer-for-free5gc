#!/usr/bin/env bash
# Job state, experiment progress and disk use on the experiment host.
source "$(dirname "$0")/remote_common.sh"
require_access
remote <<'EOF'
echo "== $(hostname) $(date -Is)"
case $(cat backend 2>/dev/null) in
slurm) squeue -j "$(cat job.id)" -o '%i %T %M %l %R' 2>/dev/null || echo "job $(cat job.id) not queued" ;;
systemd) systemctl --user is-active nasfuzz.service || true ;;
tmux) tmux has-session -t nasfuzz 2>/dev/null && echo "tmux session running" || echo "no tmux session" ;;
*) echo "not started" ;;
esac
run=repo/whitebox/results/experiment/$EXPERIMENT_ID
[ -f "$run/experiment.json" ] && python3 repo/whitebox/experiment.py status "$run"
du -sh "$run" 2>/dev/null || true
df -h . | tail -1
EOF
