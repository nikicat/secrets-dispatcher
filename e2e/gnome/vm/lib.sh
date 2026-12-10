# shellcheck shell=bash

RUN=$(dirname "${BASH_SOURCE[0]}")/run.sh

log() { printf '\n=== %s\n' "$*"; }

die() {
    echo "error: $*" >&2
    exit 1
}

# wait_for <description> <max-seconds> <command...>
wait_for() {
    local desc=$1 deadline=$((SECONDS + $2))
    shift 2
    until "$@" &>/dev/null; do
        if ((SECONDS >= deadline)); then
            echo "error: timed out waiting for $desc" >&2
            return 1
        fi
        sleep 1
    done
}

vmssh() {
    "$RUN" ssh "
        set -euo pipefail
        export XDG_RUNTIME_DIR=/run/user/\$(id -u)
        export DBUS_SESSION_BUS_ADDRESS=unix:path=\$XDG_RUNTIME_DIR/bus
        $*"
}

reboot_and_wait() {
    "$RUN" ssh 'sudo reboot' 2>/dev/null || true
    sleep 15
    wait_for "SSH after reboot" 180 "$RUN" ssh true
    "$RUN" wait-desktop
    sleep 5
}
