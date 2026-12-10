---
status: todo
tags: [bug, httpproxy, proxy]
---
# The HTTP proxy stays off when the backend is not up at start

## Goal
After a reboot (2026-12-10), the daemon started at 15:53:45, before the
keyring backend was ready. Reading the proxy's CA failed:

    ERR the HTTP proxy is off error="github: the proxy's CA: Process org.freedesktop.secrets exited with status 1"

`serveRemoteProxies` (`main.go`) gives up on the first failure, so no
`http-proxy/<remote>.sock` came up until the daemon was restarted by hand.
Meanwhile, gh in the dev containers sent its placeholder `GH_TOKEN` straight
to GitHub, which rejected it. The `ponytail:` comment there names this ceiling
("retry when the backend unlocks if restarts prove a chore"): it has now
happened at a reboot.

Done when a daemon that starts before its backend opens every remote's proxy
socket once the backend is ready, with no restart by hand.

## Next
Choose between retrying `remoteProxyHandlers` with backoff and opening the
proxy on the backend's appearance or unlock (the daemon already forwards
`org.freedesktop.secrets` PropertiesChanged signals). Either way, log each
retry once, not in a loop.

