# Shared by the remote_*.sh scripts. Source it; do not run it.
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SETTINGS=${REMOTE_SETTINGS:-$REPO/scripts/remote.env}
if [ ! -f "$SETTINGS" ]; then
    echo "Create $SETTINGS from scripts/remote.env.example first." >&2
    exit 2
fi
# shellcheck disable=SC1090
source "$SETTINGS"
: "${REMOTE_HOST:?}" "${REMOTE_DIR:?}" "${EXPERIMENT_ID:?}"
SSH_OPTIONS=(-o BatchMode=yes -o ConnectTimeout=15 -o LogLevel=ERROR)

# Run a bash script (stdin) in the deployment directory of the target.
remote() {
    local prelude
    prelude=$(printf 'set -euo pipefail; cd "$HOME"; mkdir -p %q; cd %q; ' "$REMOTE_DIR" "$REMOTE_DIR")
    # A GOROOT set by the host's profile would break the pinned toolchain.
    prelude+=$(printf 'unset GOROOT; EXPERIMENT_ID=%q; BACKEND=%q; ' "$EXPERIMENT_ID" "${BACKEND:-auto}")
    if [ "$REMOTE_HOST" = local ]; then
        { echo "$prelude"; cat; } | bash -s
    else
        # A login shell, so that tools such as sbatch are on PATH.
        { echo "$prelude"; cat; } | ssh "${SSH_OPTIONS[@]}" "$REMOTE_HOST" bash -ls
    fi
}

slurm_options() {
    local options="--cpus-per-task=${SLURM_CPUS:-2} --mem=${SLURM_MEM:-8G}"
    [ -n "${SLURM_PARTITION:-}" ] && options+=" --partition=$SLURM_PARTITION"
    [ -n "${SLURM_QOS:-}" ] && options+=" --qos=$SLURM_QOS"
    [ -n "${SLURM_NODE:-}" ] && options+=" --nodelist=$SLURM_NODE"
    echo "$options"
}

# Like remote, but for heavy work: on a Slurm cluster it runs on a compute
# node, not on the login node.
compute() {
    local script
    script=$(cat)
    remote <<EOF
cat >step.sh <<'STEP'
set -euo pipefail
$script
STEP
if command -v sbatch >/dev/null; then
    srun --ntasks=1 --time=00:30:00 $(slurm_options) bash step.sh
else
    bash step.sh
fi
EOF
}

push() { # source destination-relative-to-REMOTE_DIR [rsync options]
    local source=$1 destination=$2
    shift 2
    if [ "$REMOTE_HOST" = local ]; then
        rsync -a "$@" "$source" "$HOME/$REMOTE_DIR/$destination"
    else
        rsync -az -e "ssh ${SSH_OPTIONS[*]}" "$@" "$source" "$REMOTE_HOST:$REMOTE_DIR/$destination"
    fi
}

require_access() {
    if [ "$REMOTE_HOST" != local ] && ! ssh "${SSH_OPTIONS[@]}" "$REMOTE_HOST" true; then
        cat >&2 <<EOF
Cannot log in to $REMOTE_HOST with a key. Authorise one once, typing your
password yourself:
  ssh-copy-id -i ~/.ssh/id_ed25519.pub $REMOTE_HOST
EOF
        exit 3
    fi
}

# Prints slurm, systemd or tmux for the target.
backend() {
    remote <<'EOF'
if [ "$BACKEND" != auto ]; then echo "$BACKEND"
elif command -v sbatch >/dev/null; then echo slurm
elif [ "$(loginctl show-user "$USER" -p Linger 2>/dev/null)" = Linger=yes ]; then echo systemd
elif command -v tmux >/dev/null; then echo tmux
else
    echo "no persistent backend: enable lingering (loginctl enable-linger) or install tmux" >&2
    exit 4
fi
EOF
}
