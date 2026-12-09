---
status: blocked
deps: [Trx09c, Tas7v7, T4t9bx, Tp1v4a, Tf7z8v]
tags: [e2e, refactor]
---
# The demo's locator and pointer helpers still have open smells

## Goal
Close the findings that the third and last re-check of unsmell run
20261120-230709 left open in the Tier-2 VM demo (run directory
`.git/unsmell/20261120-230709`, `findings/recheck-3.yaml`).

## State
Split into one task per finding, listed below and in deps. r3-1 and r3-2
touch the same locator docs and share a task.

- Trx09c The demo locator's "label" means two things
- Tas7v7 gui_press repeats gui_click's locate-and-glide
- T4t9bx Panel accessible names are checked on noble only
- Tp1v4a The demo's logout comment restates the menu path
- Tf7z8v The demo's window layout is fixed at 1280x800
