#!/usr/bin/env bash
# Copy raw results and logs back, without binaries or overwriting newer files.
source "$(dirname "$0")/remote_common.sh"
require_access
destination="$REPO/whitebox/results/remote/$EXPERIMENT_ID"
mkdir -p "$destination"
source_root="$REMOTE_HOST:$REMOTE_DIR"
[ "$REMOTE_HOST" = local ] && source_root="$HOME/$REMOTE_DIR"
rsync -az --update "$source_root/repo/whitebox/results/experiment/$EXPERIMENT_ID" "$destination/"
rsync -az --update "$source_root/logs" "$destination/"
echo "copied to $destination"
