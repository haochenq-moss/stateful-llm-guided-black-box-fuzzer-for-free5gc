#!/usr/bin/env bash
# Stop after the current window. With --now, also cancel the job at once; the
# interrupted window is redone by remote_resume.sh.
source "$(dirname "$0")/remote_common.sh"
require_access
now=0
[ "${1:-}" = --now ] && now=1
remote <<EOF
run=repo/whitebox/results/experiment/\$EXPERIMENT_ID
mkdir -p "\$run" && touch "\$run/STOP"
echo "STOP requested"
if [ $now = 1 ]; then
    case \$(cat backend) in
    slurm) scancel --signal=TERM --batch "\$(cat job.id)" || true ;;
    systemd) systemctl --user stop nasfuzz.service ;;
    tmux) tmux send-keys -t nasfuzz C-c || true ;;
    esac
fi
EOF
