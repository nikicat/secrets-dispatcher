---
status: todo
tags: [e2e, demo, refactor, wrong-doc]
---
# Panel accessible names are checked on noble only

## Goal
The logout path in `e2e/gnome/vm/demo.sh` finds "System" and "Power Off Menu"
by accessible name, verified only on noble, but demos.yml also runs resolute.

Done when they are verified on resolute (`UBUNTU_SERIES=resolute make demo`):
if they hold, "GNOME 46" leaves the comment; if not, pass per-series names or
fail the demo instead of warning.

Part of Tb94vv. Found by the third re-check of unsmell run 20261120-230709 (`.git/unsmell/20261120-230709/findings/recheck-3.yaml`) (r3-4).
