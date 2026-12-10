#!/usr/bin/env bash
# Installs the given packages, retrying when a runner's mirror fetch fails.
set -euo pipefail
for attempt in 1 2 3; do
    if sudo apt-get update -qq --error-on=any &&
        sudo apt-get install -y -qq --no-install-recommends "$@"; then
        exit 0
    fi
    echo "apt attempt $attempt failed" >&2
    sleep $((attempt * 10))
done
exit 1
