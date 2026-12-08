#!/usr/bin/env python3
"""Host-side input control for the Tier-2 demo VM via QEMU's QMP input-send-event
(the guest's virtio-tablet + virtio-keyboard).

Runs on the HOST. This is the demo's ONLY input path: it drives every pointer
move/click AND every keystroke (leaving the overview, typing the keyring
password, clicking notification buttons). It deliberately replaces the old
in-guest RemoteDesktop agent so that:
  - RemoteDesktop can't drive the top-panel/quick-settings menus (injected clicks
    there don't open them), and each RemoteDesktop batch was its own session, so
    an opened menu dismissed before the next click — the host-side tablet has
    neither problem.
  - RemoteDesktop needs a linked ScreenCast stream for absolute motion, which
    lights the "screen is being shared" indicator on camera. QMP input needs no
    such session, so nothing ever appears.

Coordinates come from the locator gnome-shell extension (a pure D-Bus query, no
ScreenCast), resolved in-guest by demo.sh and passed here as guest pixels.

The guest must run with MUTTER_DEBUG_DISABLE_HW_CURSORS=1 (demo.sh sets it) so the
software cursor composites into the framebuffer VNC captures — otherwise the
moving pointer wouldn't be recorded (keystrokes need no such thing).

Reads a command script on stdin, one per line:
  glide X Y   ease the pointer to guest pixel (X, Y) with a visible, moving cursor
  move  X Y   jump the pointer to (X, Y)
  park        jump the pointer to the bottom centre, clear of the demo's windows
  click       left press + release at the current position
  type  TEXT  type TEXT into the focused window (rest of the line, spaces kept)
  key   NAME  press a named key: enter esc tab backspace space
  sleep S     wait S seconds (let a menu open/animate before the next click)
Pointer coordinates are guest pixels in a WIDTHxHEIGHT screen, mapped to QMP's
0..32767 absolute axis range. The pointer position is persisted
between invocations so glides continue from where they stopped.

Usage: qmpinput.py <qmp.sock> WIDTH HEIGHT   # script on stdin
"""

import json
import math
import os
import socket
import sys
import time
from typing import Literal, NamedTuple, NotRequired, TypedDict


# The QMP input events this script sends, as input-send-event takes them.
class AbsData(TypedDict):
    axis: Literal["x", "y"]
    value: int


class AbsEvent(TypedDict):
    type: Literal["abs"]
    data: AbsData


class BtnData(TypedDict):
    down: bool
    button: Literal["left"]


class BtnEvent(TypedDict):
    type: Literal["btn"]
    data: BtnData


class QKey(TypedDict):
    type: Literal["qcode"]
    data: str


class KeyData(TypedDict):
    down: bool
    key: QKey


class KeyEvent(TypedDict):
    type: Literal["key"]
    data: KeyData


Event = AbsEvent | BtnEvent | KeyEvent


class Command(TypedDict):
    execute: str
    arguments: NotRequired[dict[str, list[Event]]]


class QMPError(TypedDict):
    desc: str


# A line that QMP sends: its greeting, a reply to a command, or an
# asynchronous event. "return" is a Python keyword, hence the call syntax.
Message = TypedDict("Message", {"QMP": object, "return": object, "error": QMPError, "event": str}, total=False)


class Keystroke(NamedTuple):
    qcode: str
    shift: bool


if len(sys.argv) != 4:
    sys.exit(__doc__)
SOCK = sys.argv[1]
W, H = int(sys.argv[2]), int(sys.argv[3])
STATE = os.path.expanduser("~/.cache/secrets-dispatcher-qmpcursor")
PARKED: tuple[float, float] = (float(W // 2), H - 25.0)

# The keystroke for each character in the text the demo types (the keyring
# password + short shell-ish tokens). Only what's needed; unknown chars warn.
CHAR2KEY: dict[str, Keystroke] = {}
for _c in "abcdefghijklmnopqrstuvwxyz":
    CHAR2KEY[_c] = Keystroke(_c, False)
    CHAR2KEY[_c.upper()] = Keystroke(_c, True)
for _c in "0123456789":
    CHAR2KEY[_c] = Keystroke(_c, False)
CHAR2KEY[" "] = Keystroke("spc", False)
CHAR2KEY["-"] = Keystroke("minus", False)
CHAR2KEY["_"] = Keystroke("minus", True)
CHAR2KEY["."] = Keystroke("dot", False)
CHAR2KEY["/"] = Keystroke("slash", False)

# `key NAME` -> QKeyCode for the named keys the demo presses.
NAMED = {"enter": "ret", "esc": "esc", "tab": "tab", "backspace": "backspace", "space": "spc"}


def load_pos() -> tuple[float, float]:
    try:
        with open(STATE) as f:
            x, y = f.read().split()
            return float(x), float(y)
    except OSError, ValueError:
        return PARKED


def save_pos(x: float, y: float) -> None:
    try:
        with open(STATE, "w") as f:
            f.write(f"{x} {y}")
    except OSError:
        pass


class QMP:
    def __init__(self, path: str) -> None:
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(path)
        self.f = self.s.makefile("rw")
        self._read()  # the {"QMP": ...} greeting
        self._cmd({"execute": "qmp_capabilities"})

    def _read(self) -> Message:
        line = self.f.readline()
        if not line:
            sys.exit("qmpinput: QMP closed the connection")
        msg: Message = json.loads(line)
        return msg

    def _cmd(self, obj: Command) -> None:
        self.f.write(json.dumps(obj) + "\n")
        self.f.flush()
        reply = self._read()
        while "event" in reply:  # asynchronous events can arrive before the reply
            reply = self._read()
        if "error" in reply:
            sys.exit(f"qmpinput: {obj['execute']} failed: {reply['error']['desc']}")

    def send(self, events: list[Event]) -> None:
        self._cmd({"execute": "input-send-event", "arguments": {"events": events}})

    def abs_to(self, x: float, y: float) -> None:
        ax = max(0, min(32767, round(x / W * 32767)))
        ay = max(0, min(32767, round(y / H * 32767)))
        self.send(
            [
                {"type": "abs", "data": {"axis": "x", "value": ax}},
                {"type": "abs", "data": {"axis": "y", "value": ay}},
            ]
        )

    def click(self) -> None:
        self.send([{"type": "btn", "data": {"down": True, "button": "left"}}])
        time.sleep(0.08)
        self.send([{"type": "btn", "data": {"down": False, "button": "left"}}])

    def _key(self, qcode: str, down: bool) -> None:
        self.send([{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}])

    def tap(self, k: Keystroke) -> None:
        if k.shift:
            self._key("shift", True)
        self._key(k.qcode, True)
        time.sleep(0.02)
        self._key(k.qcode, False)
        if k.shift:
            self._key("shift", False)
        time.sleep(0.045)  # human pace

    def type_text(self, text: str) -> None:
        for ch in text:
            k = CHAR2KEY.get(ch)
            if k is None:
                print(f"qmpinput: no key mapping for {ch!r}, skipping", file=sys.stderr)
                continue
            self.tap(k)

    def key_named(self, name: str) -> None:
        qcode = NAMED.get(name)
        if qcode is None:
            print(f"qmpinput: unknown key name {name!r}", file=sys.stderr)
            return
        self.tap(Keystroke(qcode, False))


def ease(t: float) -> float:  # ease-in-out
    return 3 * t * t - 2 * t * t * t


def main() -> None:
    q = QMP(SOCK)
    cx, cy = load_pos()
    q.abs_to(cx, cy)
    for line in sys.stdin:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        cmd, _, arg = line.partition(" ")
        if cmd == "click":
            q.click()
        elif cmd == "type":
            q.type_text(arg)
        elif cmd == "key":
            q.key_named(arg.strip())
        elif cmd == "sleep":
            time.sleep(float(arg))
        elif cmd == "park":
            cx, cy = PARKED
            q.abs_to(cx, cy)
        elif cmd in ("glide", "move"):
            parts = arg.split()
            tx, ty = float(parts[0]), float(parts[1])
            if cmd == "move":
                cx, cy = tx, ty
                q.abs_to(cx, cy)
            else:
                dist = math.hypot(tx - cx, ty - cy)
                steps = max(8, min(60, int(dist / 12)))
                sx, sy = cx, cy
                for i in range(1, steps + 1):
                    t = ease(i / steps)
                    q.abs_to(sx + (tx - sx) * t, sy + (ty - sy) * t)
                    time.sleep(0.016)
                cx, cy = tx, ty
        else:
            print(f"qmpinput: unknown command: {line!r}", file=sys.stderr)
    save_pos(cx, cy)


if __name__ == "__main__":
    main()
