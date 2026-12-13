---
status: todo
tags: [e2e, demo, refactor, duplication]
---
# The keep-the-screen-awake block is written three times

## Goal
`gsettings set … idle-delay 0` plus `ScreenSaver SetActive false` is in demo-driver-install.sh `part2` and `uninstall`, and in demo.sh ~261.

Done when one helper does it in each place that runs in the guest (the drivers' through Tfa41b's lib).

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b2-12, x-12).
