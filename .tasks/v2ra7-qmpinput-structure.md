---
status: todo
tags: [e2e, demo, refactor]
---
# qmpinput.py maps pixels inline and dispatches on raw command strings

## Goal
In `e2e/gnome/vm/qmpinput.py`:
- `QMP.abs_to` writes the pixel-to-axis mapping twice (`max(0, min(32767, round(v / D * 32767)))`) and reads the module globals `W` and `H`. A `Screen(width, height)` type with the mapping and a named axis maximum, passed to `QMP`, owns it.
- `main` is an if-forest over the raw command lines that `demo.sh` writes, with the glide interpolation inline, unchecked `parts[0]`/`float(arg)`, and argv parsed at import time. Parse each line into a typed command in one function, dispatch through a table, extract `glide()`, and parse argv in `main`.

Done when `make check-python` passes and the demo (`make demo`) still drives the VM.

## Related
- Tf7z8v: the window layout should follow the same screen size.
- Tjqr70: a click through the notification would go through qmpinput.py.
