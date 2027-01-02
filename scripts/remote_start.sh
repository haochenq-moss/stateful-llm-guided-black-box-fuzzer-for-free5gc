#!/usr/bin/env bash
# Deploy, run a short real smoke experiment on the host, then start the long
# experiment so that it survives logout. --no-deploy and --no-smoke skip steps.
source "$(dirname "$0")/remote_common.sh"
require_access

deploy=1 smoke=1
for argument in "$@"; do
    case $argument in
        --no-deploy) deploy=0 ;;
        --no-smoke) smoke=0 ;;
        *) echo "unknown option $argument" >&2; exit 2 ;;
    esac
done
[ "$deploy" = 1 ] && "$REPO/scripts/remote_deploy.sh"

chosen=$(backend)
echo "== backend: $chosen"

if [ "$smoke" = 1 ]; then
    echo "== smoke experiment (B1 only, no LLM)"
    compute <<'EOF'
source job.env; export PATH="$GO_BIN:$PATH" GOTOOLCHAIN=local
cd repo/whitebox
python3 experiment.py run --arm B1 --repetitions 1 --budget 60 --window 12 --label smoke \
    --experiment-id "smoke-$(date +%Y%m%dT%H%M%S)" --free5gc-root ../../free5gc \
    >../../logs/smoke.log 2>&1 || { tail -30 ../../logs/smoke.log; exit 7; }
tail -4 ../../logs/smoke.log
EOF
fi

# submit.sh starts or continues the job; the job script calls it again when a
# Slurm time limit is reached.
case $chosen in
slurm)
    options="--job-name=nasfuzz --time=${SLURM_TIME:-06:00:00} $(slurm_options)"
    options+=" --signal=B:TERM@180 --output=logs/job.log --open-mode=append"
    remote <<EOF
cat >submit.sh <<'SUBMIT'
#!/usr/bin/env bash
cd "\$(dirname "\$0")" && sbatch --parsable $options remote_job.sh | tee job.id
SUBMIT
EOF
    ;;
systemd)
    remote <<'EOF'
mkdir -p ~/.config/systemd/user
cat >~/.config/systemd/user/nasfuzz.service <<UNIT
[Unit]
Description=NAS fuzzing experiment

[Service]
WorkingDirectory=$PWD
ExecStart=/usr/bin/env bash $PWD/remote_job.sh
StandardOutput=append:$PWD/logs/job.log
StandardError=append:$PWD/logs/job.log
Restart=on-failure
RestartSec=120
TimeoutStopSec=120
KillMode=mixed
MemoryAccounting=yes
CPUAccounting=yes

[Install]
WantedBy=default.target
UNIT
cat >submit.sh <<'SUBMIT'
#!/usr/bin/env bash
systemctl --user daemon-reload && systemctl --user enable --now nasfuzz.service
SUBMIT
EOF
    ;;
tmux)
    remote <<'EOF'
cat >submit.sh <<'SUBMIT'
#!/usr/bin/env bash
cd "$(dirname "$0")" && tmux new-session -d -s nasfuzz "bash remote_job.sh >>logs/job.log 2>&1"
SUBMIT
EOF
    ;;
esac
remote <<EOF
chmod +x submit.sh remote_job.sh
echo $chosen >backend
rm -f "repo/whitebox/results/experiment/\$EXPERIMENT_ID/STOP"
./submit.sh
EOF
sleep 5
"$REPO/scripts/remote_status.sh"
