---
status: todo
tags: [e2e, demo, docs]
---
# The demo harness's decisions have no design record

## Goal
`e2e/gnome/vm/demo.sh`'s 50-line header holds the demo's design decisions (host-side QMP input and VNC capture so no ScreenCast indicator shows and the recording survives the relogin) beside history ("the old in-guest RemoteDesktop agent"). qmpinput.py's docstring restates the input reason.

Done when the decisions are recorded in one design doc (an ADR beside 0010, or a section of docs/ on the Tier-2 VM), and the headers keep one line per decision that links it.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-6, x-3).
