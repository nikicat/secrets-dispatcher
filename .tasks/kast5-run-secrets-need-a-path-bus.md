---
status: todo
tags: [run, bug]
---
# `run --secret-env` fails on a session bus with an abstract socket

## Goal
`secrets-dispatcher run` reads the client secrets after it joins the
profile's network namespace (run.go, `secrets`). An abstract-socket
`DBUS_SESSION_BUS_ADDRESS`, as dbus-launch sessions use, does not cross network
namespaces, so `--secret-env` fails there. systemd sessions use a path socket
and work. Done when `--secret-env` works on both, or the requirement is stated
where `run`'s other requirements are (docs/REMOTE-PROXY.md).

Found by unsmell run 20261213-211334 (b3-12).

## Next
Options:
- Read the secrets before joining and pass them in the environment. The outer
  `run` cannot reach the proxy, though, and a profile's client secrets exist
  only once its proxy has loaded (`ReadClientSecret`).
- Have the daemon make each profile's client secrets at start, then read them
  before joining.
- Document the path-socket requirement.
