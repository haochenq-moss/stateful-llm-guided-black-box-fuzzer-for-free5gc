#!/usr/bin/env bash
# Follow the job log. Ctrl-C stops following, not the experiment.
source "$(dirname "$0")/remote_common.sh"
require_access
remote <<EOF
exec tail -n ${1:-40} ${FOLLOW---follow} logs/job.log
EOF
