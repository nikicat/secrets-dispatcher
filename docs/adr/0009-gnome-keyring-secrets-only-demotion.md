# ADR 0009: Take over from gnome-keyring by demoting only its secrets component

Date: 2026-07-18 · Status: accepted, amended by [ADR 0027](0027-the-dispatcher-takes-the-keyring-control-socket.md)

## Context

On GNOME, installing the dispatcher means taking `org.freedesktop.secrets` from
gnome-keyring and keeping it, while gnome-keyring keeps serving the actual
secrets privately. gnome-keyring is started three ways: systemd user units,
D-Bus activation, and `pam_gnome_keyring` at login, plus XDG autostart. Users
will only try this near their real keyring if it is fully reversible.
gnome-keyring shows its unlock dialog by calling
`org.gnome.keyring.SystemPrompter` on its own session bus, a name that
gnome-shell owns on a real GNOME desktop.

## Decision

- **Demote, don't mask.** A spike (PR #14, Ubuntu 24.04 GNOME) found that
  masking gnome-keyring's units does not hold: at the next login
  `pam_gnome_keyring` respawns an unmanaged `--daemonize --login` daemon that
  re-grabs the name, and the pkcs11 component dies with the mask. Closing that
  hole takes root-level PAM edits, which is too invasive. Instead the
  dispatcher installs a user drop-in limiting the session daemon to
  `--components=pkcs11`, a `Hidden=true` shadow of its autostart entry (which
  systemd's xdg-autostart-generator honors), and a D-Bus activation mask, and
  runs gnome-keyring's secrets component as its private backend. The daemon
  and its control socket stay, so PAM keeps unlocking it with the login
  password.
- **Every change is a user-level file, and the files are the record,** so
  `service uninstall` and the `try` trial restore the previous state exactly.
  The dispatcher recognises its own files by their content, backs up a user
  file it displaces beside it, and records nothing elsewhere.
- **The private backend's unlock prompt reaches gnome-shell.** The dispatcher
  claims `org.gnome.keyring.SystemPrompter` on the backend bus as soon as it
  connects, without waiting for gnome-shell's prompter. Otherwise the backend
  bus D-Bus-activates the `gcr-prompter` fallback the moment gnome-keyring asks
  to unlock, and inside the graphical session that fallback draws its own GTK
  dialog. Each prompt is forwarded to gnome-shell's prompter, found by name when
  the prompt opens, so a relogin or a gnome-shell restart needs nothing
  re-armed. Each prompt stays with the prompter that calls back first, even
  when another prompter takes the name later. If that prompter leaves the
  session bus, the dispatcher tells gnome-keyring that the prompt is over. The
  prompt's exchange, which carries the DH-encrypted password, is
  forwarded verbatim between gnome-keyring and gnome-shell, so the dispatcher
  never sees the plaintext.
- **The provider is detected, not configured:** the current name owner's exe
  picks the topology, and `--backend gnome-keyring` is a keyword, not a path.

## Consequences

- `try` can take over and restore on Ctrl-C without touching anything outside
  the user's config.
- Re-grab vectors change between Ubuntu releases, so this is verified on a real
  GNOME desktop on every PR ([ADR 0010](0010-e2e-on-a-real-desktop-vm.md)).
