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

# Runs a remote script under set -e. A negated command does not trip set -e,
# so its negative checks call refute instead.
vmssh() {
    "$RUN" ssh "
        set -euo pipefail
        refute() { ! \"\$@\"; }
        export XDG_RUNTIME_DIR=/run/user/\$(id -u)
        export DBUS_SESSION_BUS_ADDRESS=unix:path=\$XDG_RUNTIME_DIR/bus
        $*"
}

# Reboots the VM and waits for its sshd, without logging in.
reboot_vm() {
    "$RUN" ssh 'sudo systemctl reboot' 2>/dev/null || true
    sleep 15
    "$RUN" wait-sshd
}

reboot_and_wait() {
    reboot_vm
    "$RUN" wait-desktop
    sleep 5
}

# qmp runs a host-side input script (read on stdin: glide/move/click/type/key/
# sleep) against the guest via QMP, in guest pixels on the screen run.sh pins.
qmp() {
    local width height
    read -r width height < <("$RUN" screen-size)
    python3 "$(dirname "$RUN")/qmpinput.py" "$("$RUN" qmp-sock)" "$width" "$height"
}
