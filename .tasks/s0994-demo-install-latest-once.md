---
status: todo
tags: [e2e, demo, refactor, duplication]
---
# Both drivers type the install-from-README sequence

## Goal
demo-driver.sh `open` and demo-driver-install.sh `part1` run the same sequence: remove the old binary, type `go install`, wait for it, `swap_fixed`, type `export PATH`. demo.sh's prep warms the same module path, which must match what the drivers type.

Done when an `install_latest <session>` helper in Tfa41b's shared lib does it, and the module path is named once.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b2-11, x-13).
