---
status: todo
tags: [e2e, refactor, duplication]
---
# The secrets owner lookup is written four times

## Goal
The org.freedesktop.secrets owner lookup (busctl GetConnectionUnixProcessID, then readlink /proc/<pid>/exe) is in scenario.sh `owner_exe`, inline in demo.sh `demo_uninstall`, and in both drivers' `owner_is`.

Done when one helper does it. The drivers' copies join through Tfa41b; `owner_exe` can move to lib.sh for the host-side two.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-11, x-11).
