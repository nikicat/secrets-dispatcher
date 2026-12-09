---
status: todo
tags: [e2e, demo, refactor]
---
# The demo's window layout is fixed at 1280x800

## Goal
The parked pointer follows the screen size (`qmpinput.py`), but the windows it
must clear (`demo-driver.sh`, `demo-driver-install.sh`) are placed for a fixed
1280x800.

Done when the windows are placed relative to the size passed in.

Part of Tb94vv. Found by the third re-check of unsmell run 20261120-230709 (`.git/unsmell/20261120-230709/findings/recheck-3.yaml`) (r3-6).

## Related
- Tv2ra7: qmpinput.py's screen size becomes a `Screen` type.
