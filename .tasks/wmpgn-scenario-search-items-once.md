---
status: todo
tags: [e2e, refactor, duplication]
---
# scenario.sh writes the SearchItems call twice

## Goal
The SearchItems busctl call on ITEM_ATTRS is in `expect_item_visible` and again in `leg_approval` (`e2e/gnome/vm/scenario.sh` ~92 and ~255).

Done when a `search_items` helper returns the item paths and both use it.

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b1-19).
