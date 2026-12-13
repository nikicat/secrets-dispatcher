---
status: todo
tags: [e2e, demo, refactor, split-protocol]
---
# verify_secret re-spells SECRET_VALUE's prefix

## Goal
`verify_secret` in `e2e/gnome/vm/demo.sh` greps for `ghp_super_secret_key` instead of deriving it from `$SECRET_VALUE`, so changing the value breaks the check.

Done when it greps a prefix of `$SECRET_VALUE`.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-18).
