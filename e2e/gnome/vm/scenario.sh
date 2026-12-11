#!/usr/bin/env bash
# Tier-2 acceptance scenario on a real GNOME desktop VM (ADR 0010). It covers
# the reversible trial and the takeover from gnome-keyring and its reversal
# (ADR 0009, ADR 0027). main runs these legs in order:
#   leg_push_binary   copies the binaries into the VM.
#   leg_baseline      stock gnome-keyring owns the name; seeds a secret.
#   leg_notification  real gnome-shell keeps the approval notification.
#   leg_try_dry_run   try --dry-run changes nothing.
#   leg_trial         try takes over; SIGINT restores every user-level file
#                     byte-exact.
#   leg_takeover      service install --mode local --start; the dispatcher
#                     owns the name and the pre-takeover secret is visible
#                     through it.
#   leg_prompt        Unlock then Dismiss through the dispatcher.
#   leg_approval      a blocked GetSecret is approved via the CLI.
#   leg_reboot        after a session restart gnome-keyring does not re-grab.
#   leg_password_login  autologin off: a gdm password login unlocks the
#                     backend's keyring, with one gnome-keyring and no prompt.
#   leg_first_login   linger off: the first login after boot unlocks it too.
#   leg_uninstall     gnome-keyring owns again, the secret is intact, its
#                     stock units are back, no dispatcher state is left.
#
# Autologin realism (up to leg_reboot): PAM gets no password, so the login
# collection is LOCKED —
# exactly like a stock autologin desktop. Non-interactive unlock of a running
# unit-managed gnome-keyring is not possible (--unlock only works when it
# becomes the daemon itself), so the data-continuity gate uses SearchItems:
# item attributes live unencrypted in login.keyring, and SearchItems reports
# matches in its locked[] array straight through dispatcher -> private backend
# -> keyring files. The interactive unlock UX itself is covered by the Tier-1
# prompt-forwarding gates (fast.sh) and Prompt.Dismiss here.
#
# Usage: scenario.sh <secrets-dispatcher-binary> [leg...]
#   With no legs, the full scenario runs in order. Naming legs (the leg_*
#   function names below) runs just those — handy when iterating — but each
#   leg assumes the end state of the ones before it: legs up to leg_trial
#   start AND end with stock gnome-keyring in front; leg_takeover leaves the
#   dispatcher in front for leg_prompt/leg_approval/leg_reboot, and
#   leg_uninstall returns to stock.
#
# shellcheck disable=SC2016,SC2088  # single-quoted $… and ~ are deliberate:
# they are remote scripts, expanded by the VM's shell, not this one.
set -euo pipefail

BIN=$(readlink -f "${1:?usage: scenario.sh <secrets-dispatcher-binary> [leg...]}")
# shellcheck source=SCRIPTDIR/lib.sh
source "$(dirname "$0")/lib.sh"
KEYRING_PW=tier2-keyring-password
ITEM_ATTRS="service tier2 user demo"
# NOTIFPROBE (env, optional): path to the notifprobe binary for
# leg_notification — the no-auto-expire gate (ADR 0007) against real gnome-shell.
NOTIFPROBE=${NOTIFPROBE:+$(readlink -f "$NOTIFPROBE")}

# --- helpers ---

owner_exe() {
    vmssh '
        pid=$(busctl --user call org.freedesktop.DBus /org/freedesktop/DBus \
            org.freedesktop.DBus GetConnectionUnixProcessID s org.freedesktop.secrets 2>/dev/null \
            | sed "s/^u //") || { echo none; exit 0; }
        readlink "/proc/$pid/exe" || echo unreadable'
}

expect_owner() {
    local want=$1 got
    got=$(owner_exe)
    if [[ "$got" != *"$want"* ]]; then
        echo "error: org.freedesktop.secrets owner is '$got', expected '$want'" >&2
        exit 1
    fi
    echo "   owner: $got"
}

wait_owner() {
    local want=$1 i
    for ((i = 0; i < 30; i++)); do
        [[ "$(owner_exe)" == *"$want"* ]] && return 0
        sleep 1
    done
    echo "error: org.freedesktop.secrets owner never became '$want' (is: $(owner_exe))" >&2
    return 1
}

# Byte-exact fingerprint of every user-level file the takeover touches (plus
# the user's own config, which must never change). The reversible trial must leave
# this identical. find fails on dirs that don't exist yet on a stock desktop
# (e.g. ~/.config/autostart) — that's fine, absent stays absent.
state_snapshot() {
    vmssh '(find ~/.config/systemd/user ~/.config/autostart ~/.config/secrets-dispatcher \
        ~/.local/share/dbus-1 -type f 2>/dev/null || true) | sort | xargs -r md5sum'
}

# The pre-takeover item must be visible via SearchItems (unlocked or locked
# array — the collection is locked on an autologin desktop).
expect_item_visible() {
    vmssh "timeout 10 busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
        org.freedesktop.Secret.Service SearchItems 'a{ss}' 2 $ITEM_ATTRS \
        | grep -q '/org/freedesktop/secrets/collection/login/'"
    echo "   pre-takeover item visible via SearchItems"
}

dump_try_log() { vmssh 'cat /tmp/try.log' >&2; }

# The session's keyring control directory, and the backend's (ADR 0027).
SESSION_KEYRING='/run/user/[0-9]*/keyring'
BACKEND_KEYRING='/run/user/[0-9]*/secrets-dispatcher/keyring'

# Exactly one gnome-keyring runs, the backend. noble's autostart clients
# (gnome-keyring-daemon --start) come and go at login, so this waits them out.
expect_one_keyring() {
    vmssh "for i in \$(seq 20); do
            [ \"\$(pgrep -c -x gnome-keyring-d)\" = 1 ] \
                && pgrep -f -- '--control-directory=$BACKEND_KEYRING\$' >/dev/null && exit 0
            sleep 1
        done
        pgrep -a gnome-keyring >&2; exit 1" \
        || die "expected exactly one gnome-keyring, the backend"
    echo "   one gnome-keyring: the backend"
}

# Reboots and waits for gdm's greeter, without logging in as e2e: an ssh login
# starts the user's systemd, which is what linger would do. ssh-keyscan does
# not log in.
reboot_to_greeter() {
    "$RUN" ssh 'sudo systemctl reboot' 2>/dev/null || true
    sleep 15
    wait_for "sshd after reboot" 180 ssh-keyscan -p "${SSH_PORT:-2222}" 127.0.0.1
    # gdm's greeter comes up shortly after sshd.
    sleep 30
}

# Logs e2e in at gdm's greeter over QMP, with the password typed, then waits
# for the session. PAM opens the session within the sleep, before any ssh.
gdm_password_login() {
    local width height
    read -r width height < <("$RUN" screen-size)
    printf 'key enter\nsleep 2\ntype %s\nkey enter\n' "$KEYRING_PW" \
        | python3 "$(dirname "$0")/qmpinput.py" "$("$RUN" qmp-sock)" "$width" "$height"
    sleep 15
    "$RUN" wait-desktop
    sleep 5
}

# PAM's login password reached the backend: its login keyring is unlocked, so
# no app makes GNOME ask for the password again (PR #35).
expect_login_unlocked() {
    vmssh '
        sudo journalctl -b --no-pager | grep -E "gkr-pam: (unlocked|couldn.t|the password)" >&2 || true
        locked=$(timeout 10 busctl --user get-property org.freedesktop.secrets \
            /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked)
        echo "   Locked: $locked"
        [ "$locked" = "b false" ]' || die "the backend's login keyring is locked after a password login"
    # Unlocking an unlocked collection needs no prompt: Unlock answers "/".
    vmssh 'timeout 10 busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
            org.freedesktop.Secret.Service Unlock ao 1 /org/freedesktop/secrets/collection/login \
            | grep -q "\"/\"$"' || die "unlocking the login keyring still needs a prompt"
    vmssh 'if pgrep -a gcr-prompter; then exit 1; fi' || die "a gcr-prompter dialog is up"
    expect_item_visible
    echo "   login keyring unlocked by PAM, no prompt"
    expect_one_keyring
}

# --- legs ---

vmscp() { # <local-file> <remote-name-under-~/.local/bin>
    # scp to a temp name + mv: replaces the inode, so it works even when a
    # previous scenario run left a process running from this path (ETXTBSY).
    "$RUN" scp "$1" ".local/bin/$2.new"
    "$RUN" ssh "mv ~/.local/bin/$2.new ~/.local/bin/$2"
}

leg_push_binary() {
    log "pushing binaries into the VM"
    "$RUN" ssh 'mkdir -p ~/.local/bin'
    vmscp "$BIN" secrets-dispatcher
    if [[ -n "$NOTIFPROBE" ]]; then
        vmscp "$NOTIFPROBE" notifprobe
    fi
}

leg_notification() {
    log "real gnome-shell must not auto-expire the approval notification"
    [[ -n "$NOTIFPROBE" ]] || {
        echo "error: leg_notification needs NOTIFPROBE=<path to notifprobe binary>" >&2
        exit 1
    }
    # Banner display — and with it the expiry timer this gate depends on —
    # needs an unblanked, unlocked screen (blanked sessions defer banners
    # indefinitely). Same runtime settings demo.sh uses.
    # Generous outer timeout: notifprobe retries its control for up to ~2 min
    # while a freshly-booted session settles (see notifprobe/main.go).
    vmssh '
        gsettings set org.gnome.desktop.session idle-delay 0
        gsettings set org.gnome.desktop.screensaver lock-enabled false
        timeout 180 ~/.local/bin/notifprobe'
}

leg_baseline() {
    log "baseline: stock unit-managed gnome-keyring owns the name"
    expect_owner gnome-keyring-daemon

    log "baseline: seed a secret into the login keyring"
    # A running unit-managed daemon cannot be unlocked non-interactively, so
    # pause the units and let a single-shot --unlock daemon create the
    # (unlocked) login keyring, store the secret, then hand back to the stock
    # units. The secret lands in ~/.local/share/keyrings/login.keyring, which
    # every later daemon (stock or demoted private backend) reads.
    vmssh "
        systemctl --user stop gnome-keyring-daemon.service gnome-keyring-daemon.socket
        printf '%s' $KEYRING_PW | gnome-keyring-daemon --unlock --components=secrets >/dev/null
        sleep 1
        printf 'takeover-survivor' | timeout 10 secret-tool store --label='Tier2' $ITEM_ATTRS
        [[ \$(timeout 10 secret-tool lookup $ITEM_ATTRS) == takeover-survivor ]]
        pkill -f '^gnome-keyring-daemon' || true
        sleep 1
        systemctl --user start gnome-keyring-daemon.socket gnome-keyring-daemon.service
        sleep 2"
    expect_owner gnome-keyring-daemon
    expect_item_visible
    echo "   baseline secret persisted to login.keyring"

    log "pre-seeding config with an approve rule for test tools"
    vmssh '
        mkdir -p ~/.config/secrets-dispatcher
        cat > ~/.config/secrets-dispatcher/config.yaml <<EOF
serve:
  notifications: false
  rules:
    - name: allow test tools
      action: approve
      process:
        exe: /usr/bin/busctl
EOF'
}

leg_try_dry_run() {
    log "TRY: --dry-run prints the plan and changes nothing"
    local before dryrun_out
    before=$(state_snapshot)
    dryrun_out=$(vmssh '~/.local/bin/secrets-dispatcher try --dry-run')
    grep -q 'secrets-dispatcher.service' <<<"$dryrun_out"
    [[ "$(state_snapshot)" == "$before" ]] || {
        echo "error: try --dry-run changed user files" >&2
        exit 1
    }
    echo "   dry-run listed the unit changes and left the system untouched"
}

leg_trial() {
    log "TRY: reversible trial — takeover, then Ctrl-C restores byte-exact"
    local before after
    before=$(state_snapshot)
    # Plain `nohup cmd &` (no compound list): $! must be the dispatcher
    # itself, not a wrapping subshell, or the SIGINT below never reaches it.
    vmssh 'rm -f /tmp/try.log
        nohup ~/.local/bin/secrets-dispatcher try >/tmp/try.log 2>&1 &
        echo $! > /tmp/try.pid'
    wait_owner secrets-dispatcher || { dump_try_log; exit 1; }
    expect_owner secrets-dispatcher
    expect_item_visible

    vmssh 'kill -INT $(cat /tmp/try.pid)'
    vmssh 'for i in $(seq 40); do kill -0 $(cat /tmp/try.pid) 2>/dev/null || exit 0; sleep 0.5; done
        echo "try did not exit after SIGINT" >&2; exit 1' \
        || { dump_try_log; exit 1; }
    wait_owner gnome-keyring-daemon || { dump_try_log; exit 1; }
    expect_item_visible
    after=$(state_snapshot)
    if [[ "$after" != "$before" ]]; then
        echo "error: trial did not restore user files byte-exact" >&2
        diff <(echo "$before") <(echo "$after") >&2 || true
        dump_try_log
        exit 1
    fi
    vmssh '! test -e "$XDG_RUNTIME_DIR/secrets-dispatcher/try-config.yaml"'
    echo "   trial reversed byte-exact, trial config gone"
}

leg_takeover() {
    log "TAKEOVER: service install --mode local --start"
    vmssh '~/.local/bin/secrets-dispatcher service install --mode local --start'
    sleep 3
    expect_owner secrets-dispatcher

    log "status doctor reports a healthy takeover"
    vmssh '~/.local/bin/secrets-dispatcher service status'

    log "session gnome-keyring masked, the backend runs secrets and pkcs11, the dispatcher holds its sockets"
    vmssh "
        [ \"\$(systemctl --user is-enabled gnome-keyring-daemon.socket gnome-keyring-daemon.service | sort -u)\" = masked ]
        ! pgrep -af -- '--control-directory=$SESSION_KEYRING\$' || exit 1
        pgrep -f -- '--components=secrets,pkcs11 --control-directory=$BACKEND_KEYRING\$' >/dev/null
        systemctl --user is-active secrets-dispatcher-keyring-control.socket secrets-dispatcher-keyring-pkcs11.socket \
            secrets-dispatcher-backend.socket >/dev/null"
    expect_one_keyring

    log "pre-takeover secret visible THROUGH the dispatcher"
    expect_item_visible
}

leg_prompt() {
    log "prompt plumbing works in the real topology: Unlock -> Dismiss"
    vmssh '
        prompt=$(timeout 10 busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
            org.freedesktop.Secret.Service Unlock ao 1 /org/freedesktop/secrets/collection/login \
            | grep -o "/org/freedesktop/secrets/prompt/[[:alnum:]_/]*")
        [[ -n "$prompt" ]]
        timeout 10 busctl --user call org.freedesktop.secrets "$prompt" org.freedesktop.Secret.Prompt Dismiss'
    echo "   Unlock returned a prompt path and Dismiss was forwarded"
}

leg_approval() {
    log "a blocked GetSecret is APPROVED via the CLI (leg_prompt only Dismisses)"
    # Assumes leg_takeover's end-state: the dispatcher is installed and in front.
    # Only GetSecret/GetSecrets are approval-gated (SearchItems/OpenSession are
    # not), and approval runs BEFORE the session is validated — so a GetSecret on
    # the real (locked) login item with a dummy session "/" blocks pending
    # approval without needing an unlocked keyring (impossible non-interactively
    # post-takeover; the value-returning path is shown in the demo, which unlocks
    # interactively). The pre-seeded rule auto-approves /usr/bin/busctl, so the
    # request is driven from a copy at another path that no rule matches.
    vmssh "timeout 10 busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
        org.freedesktop.Secret.Service SearchItems 'a{ss}' 2 $ITEM_ATTRS \
        | grep -o '/org/freedesktop/secrets/collection/login/[[:alnum:]_/]*' | head -1 > /tmp/fa.item
        [ -s /tmp/fa.item ]"
    vmssh '
        cp /usr/bin/busctl /tmp/fake-agent
        cat > /tmp/fa-run.sh <<EOF
item=\$(cat /tmp/fa.item)
/tmp/fake-agent --user call org.freedesktop.secrets "\$item" \
    org.freedesktop.Secret.Item GetSecret o / >/tmp/fa.out 2>&1
echo done > /tmp/fa.exit
EOF
        rm -f /tmp/fa.exit /tmp/fa.out
        setsid sh /tmp/fa-run.sh >/dev/null 2>&1 &'

    local id
    id=$(vmssh 'for i in $(seq 15); do
            id=$(~/.local/bin/secrets-dispatcher list --json 2>/dev/null \
                | python3 -c "import sys,json; r=json.load(sys.stdin); print(r[0][\"id\"] if r else \"\")" 2>/dev/null)
            [ -n "$id" ] && { echo "$id"; exit 0; }
            sleep 1
        done; exit 1') || { echo "error: blocked GetSecret never became a pending request" >&2; exit 1; }
    echo "   pending request: $id"
    vmssh '[ ! -e /tmp/fa.exit ]' || { echo "error: request did not block pending approval" >&2; exit 1; }

    vmssh "~/.local/bin/secrets-dispatcher approve $id"
    vmssh 'for i in $(seq 15); do [ -e /tmp/fa.exit ] && exit 0; sleep 1; done
        echo "GetSecret still blocked after approve" >&2; exit 1' \
        || { echo "error: approved request did not unblock the client" >&2; exit 1; }
    vmssh '[ "$(~/.local/bin/secrets-dispatcher list --json 2>/dev/null \
        | python3 -c "import sys,json;print(len(json.load(sys.stdin)))")" = 0 ]' \
        || { echo "error: pending queue not empty after approve" >&2; exit 1; }
    echo "   CLI approve resolved the request, client unblocked"
}

leg_reboot() {
    log "REBOOT: gnome-keyring must NOT re-grab"
    reboot_and_wait
    sleep 5
    expect_owner secrets-dispatcher
    expect_item_visible
    echo "   still in front after a full session restart"
}

leg_password_login() {
    log "PASSWORD LOGIN: PAM's password unlocks the backend's keyring (ADR 0027)"
    # The user's password is the keyring's, as on a desktop whose keyring was
    # made at the first login.
    vmssh "
        echo 'e2e:$KEYRING_PW' | sudo chpasswd
        sudo sed -i 's/^AutomaticLoginEnable=.*/AutomaticLoginEnable=false/' /etc/gdm3/custom.conf"
    "$RUN" ssh 'sudo systemctl reboot' 2>/dev/null || true
    sleep 15
    wait_for "SSH after reboot" 180 "$RUN" ssh true
    # No session of e2e's runs yet, so any gnome-shell is the greeter's.
    wait_for "gdm's greeter" 120 "$RUN" ssh 'pgrep -x gnome-shell'
    sleep 5
    gdm_password_login
    expect_owner secrets-dispatcher
    expect_login_unlocked
}

leg_first_login() {
    log "FIRST LOGIN AFTER BOOT, linger off: PAM's connection starts the dispatcher"
    vmssh 'sudo loginctl disable-linger e2e'
    reboot_to_greeter
    gdm_password_login
    vmssh '[ "$(loginctl show-user e2e -p Linger)" = Linger=no ]' || die "linger is still on"
    expect_owner secrets-dispatcher
    expect_login_unlocked
    vmssh 'sudo loginctl enable-linger e2e'
}

leg_uninstall() {
    log "UNINSTALL: full reversal"
    vmssh '~/.local/bin/secrets-dispatcher service uninstall'
    sleep 3
    # Poke the name so D-Bus activation (now unmasked) can restart
    # gnome-keyring if try-restart didn't already.
    vmssh 'timeout 10 busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
        org.freedesktop.DBus.Properties Get ss org.freedesktop.Secret.Service Collections >/dev/null'
    expect_owner gnome-keyring-daemon
    expect_item_visible
    echo "   gnome-keyring restored as owner, secret intact"

    log "no leftover dispatcher state"
    # test ! -e, not ! test -e: a negated command does not trip set -e.
    vmssh '
        test ! -e ~/.config/systemd/user/gnome-keyring-daemon.service.d/50-secrets-dispatcher.conf
        test ! -e ~/.config/systemd/user/gnome-keyring-daemon.service
        test ! -e ~/.config/systemd/user/gnome-keyring-daemon.socket
        [ -z "$(find ~/.config/systemd/user -name "secrets-dispatcher*" 2>/dev/null)" ]
        test ! -e ~/.config/autostart/gnome-keyring-secrets.desktop
        test ! -e ~/.local/share/dbus-1/services/org.freedesktop.secrets.service'

    log "the stock gnome-keyring units are back, and its socket listens"
    vmssh "
        for u in gnome-keyring-daemon.socket gnome-keyring-daemon.service; do
            systemctl --user show -p LoadState -p FragmentPath -p ActiveState \$u
            [ \"\$(systemctl --user show -P FragmentPath \$u)\" = /usr/lib/systemd/user/\$u ]
            [ \"\$(systemctl --user is-enabled \$u)\" = enabled ]
            [ \"\$(systemctl --user is-active \$u)\" = active ]
        done
        pgrep -f -- '--control-directory=$SESSION_KEYRING\$' >/dev/null
        ! pgrep -af -- '--control-directory=$BACKEND_KEYRING\$' || exit 1"

    log "status doctor reports clean after uninstall"
    vmssh '~/.local/bin/secrets-dispatcher service status'
}

# --- driver ---

main() {
    if (($#)); then
        local leg
        for leg in "$@"; do "$leg"; done
        log "PASS: $*"
        return
    fi
    leg_push_binary
    leg_baseline
    leg_notification
    leg_try_dry_run
    leg_trial
    leg_takeover
    leg_prompt
    leg_approval
    leg_reboot
    leg_password_login
    leg_first_login
    leg_uninstall
    log "PASS: takeover, trial reversibility, notification persistence, CLI approval, re-grab resistance, PAM unlock at a password login, and full reversal all verified"
}

main "${@:2}"
