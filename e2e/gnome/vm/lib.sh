# shellcheck shell=bash
# Helpers shared by demo.sh and scenario.sh, which source this file.

RUN=$(dirname "${BASH_SOURCE[0]}")/run.sh

log() { printf '\n=== %s\n' "$*"; }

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
    local i
    for ((i = 0; i < 60; i++)); do
        "$RUN" ssh true 2>/dev/null && break
        sleep 3
    done
    "$RUN" wait-desktop
    sleep 5
}
