# ADR 0027: one gnome-keyring, behind the dispatcher, which takes its control socket

Date: 2026-12-11 · Status: accepted

Amends [ADR 0009](0009-gnome-keyring-secrets-only-demotion.md).

## Context

ADR 0009 splits gnome-keyring in two. The session daemon is demoted to
`--components=pkcs11` and keeps the standard control socket,
`$XDG_RUNTIME_DIR/keyring/control`. A second gnome-keyring, the backend, serves
the secrets on a private bus, with a private control socket.

At a password login, `pam_gnome_keyring` sends the login password to whatever
listens on the standard control socket, and to nothing else. That is the
demoted daemon, which holds no secrets. So the backend's login keyring stays
locked, and the first app that asks for a secret makes GNOME ask for the
password again (PR #35). ADR 0009 says "PAM keeps unlocking it with the login
password". That is true, but the daemon it unlocks is the wrong one.

The session daemon was kept only because masking it did not hold: at the next
login `pam_gnome_keyring` found no control socket and started a daemon of its
own, which took `org.freedesktop.secrets` back. PAM starts a daemon only when
nothing listens on the control socket.

Two other ways to give the backend the password were considered:
- **The backend listens on the standard control socket** (PR #35). The backend
  must already run when PAM connects, which needs linger. Ubuntu's
  `gnome-keyring-daemon.socket` listens on the same path. The demoted daemon
  moves to another control directory, and the pkcs11 socket moves with it, so
  apps that look for the pkcs11 socket at the standard path find nothing.
- **The backend is socket-activated on the standard control socket.** That
  needs no linger and no relay, and the login password never passes through
  the dispatcher. It was not chosen because the dispatcher is meant to be the
  one front for every client of the keyring, PAM included.

## Decision

**Only one gnome-keyring runs: the backend, on a private bus, with a private
control directory. The dispatcher takes the standard control directory's
sockets through systemd socket activation and relays them to the backend.**

- **The session daemon is masked, not demoted.** User-level files mask its
  systemd units, its socket unit included, its D-Bus activation and its
  autostart entry. PAM finds the dispatcher's socket listening, so it starts no
  daemon of its own. The unit masks are empty unit files, not the `/dev/null`
  symlinks that `systemctl mask` makes, so a mask the user made stays theirs.
- **The dispatcher owns the standard control directory's sockets.** Two socket
  units of its own listen, one on `%t/keyring/control` and one on
  `%t/keyring/pkcs11`. There are two because `FileDescriptorName=` gives every
  socket of a unit the same name. PAM's connection at login starts the
  dispatcher, if it is not already running. Linger is not needed.
- **The dispatcher relays each connection byte for byte** to the same socket in
  the backend's control directory. It does not parse the control protocol, so
  an unlock, a password change and whatever gnome-keyring adds later all pass
  through unchanged.
- **systemd also holds the backend's control socket**, with a socket unit in
  the backend's private control directory, as Ubuntu's own
  `gnome-keyring-daemon.socket` does for the stock daemon. The socket exists
  before the backend runs, so a relayed connection waits in the queue while the
  backend starts, and the relay needs no retry.
- **The backend runs secrets and pkcs11**, so certificates and smart cards
  keep working. gnome-keyring's ssh agent is not carried over: Ubuntu 26.04's
  gnome-keyring no longer has one, and on 24.04 a user who relies on it
  loses it.
- **Every change is still a user-level file**, as ADR 0009 requires, and
  `service uninstall` and `try` restore the stock daemon.

## Consequences

- At a password login the backend's login keyring is unlocked, and no dialog
  asks again. An autologin still gives PAM no password, so its keyring stays
  locked until the user unlocks it.
- The login password passes through the dispatcher's memory on its way to the
  backend. ADR 0009's unlock prompt still forwards its exchange encrypted.
  This changes nothing under
  [ADR 0026](0026-isolation-is-a-vm-boundary.md): a process of the same user
  can already read the backend's memory.
- If the dispatcher cannot start, the keyring stays locked at login, as it is
  today.
- The dispatcher depends on the names of the sockets in gnome-keyring's
  control directory, which gnome-keyring does not document as an interface. The GNOME VM tests
  ([ADR 0010](0010-e2e-on-a-real-desktop-vm.md)) cover a password login on each
  release.
- With gnome-keyring as the backend, the demotion's drop-in and the backend's
  `--components=secrets` go away. Another backend over a gnome-keyring provider
  still demotes it, as ADR 0009 decides.
- A spike on Ubuntu 24.04 and 26.04, with `systemd-socket-proxyd` as the relay,
  found that a password login unlocks the keyring with one gnome-keyring
  running, pkcs11 works through the relay, a password change re-keys the
  keyring, and the first login after boot works without linger. While the
  backend's control socket was its own, a relayed connection that came before
  it existed lost one login.
