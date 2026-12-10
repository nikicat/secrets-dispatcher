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
Pointer coordinates are guest pixels in a WIDTHxHEIGHT screen. The pointer
position is persisted between invocations so glides continue from where they stopped.

Usage: qmpinput.py <qmp.sock> WIDTH HEIGHT   # script on stdin
"""

import json
import math
import os
import socket
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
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


class Point(NamedTuple):
    x: float
    y: float


AXIS_MAX = 32767


class AxisPoint(NamedTuple):
    x: int
    y: int


class Screen(NamedTuple):
    """The guest screen in pixels, which QMP's absolute axes span as 0..AXIS_MAX."""

    width: int
    height: int

    @staticmethod
    def _axis(v: float, size: int) -> int:
        return max(0, min(AXIS_MAX, round(v / size * AXIS_MAX)))

    def axes(self, p: Point) -> AxisPoint:
        return AxisPoint(self._axis(p.x, self.width), self._axis(p.y, self.height))

    @property
    def parked(self) -> Point:
        return Point(self.width // 2, self.height - 25)


STATE = os.path.expanduser("~/.cache/secrets-dispatcher-qmpcursor")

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

# `key NAME` -> the keystroke for the named keys the demo presses.
NAMED: dict[str, Keystroke] = {
    "enter": Keystroke("ret", False),
    "esc": Keystroke("esc", False),
    "tab": Keystroke("tab", False),
    "backspace": Keystroke("backspace", False),
    "space": CHAR2KEY[" "],
}


class QMP:
    def __init__(self, path: str, screen: Screen) -> None:
        self.screen = screen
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

    def abs_to(self, p: Point) -> None:
        a = self.screen.axes(p)
        self.send(
            [
                {"type": "abs", "data": {"axis": "x", "value": a.x}},
                {"type": "abs", "data": {"axis": "y", "value": a.y}},
            ]
        )


def ease(t: float) -> float:  # ease-in-out
    return 3 * t * t - 2 * t * t * t


class Input:
    def __init__(self, qmp: QMP) -> None:
        self.qmp = qmp
        self.at = self._load()
        qmp.abs_to(self.at)

    def _load(self) -> Point:
        try:
            with open(STATE) as f:
                x, y = f.read().split()
                return Point(float(x), float(y))
        except OSError, ValueError:
            return self.qmp.screen.parked

    def save(self) -> None:
        try:
            with open(STATE, "w") as f:
                f.write(f"{self.at.x} {self.at.y}")
        except OSError:
            pass

    def move(self, to: Point) -> None:
        self.qmp.abs_to(to)
        self.at = to

    def park(self) -> None:
        self.move(self.qmp.screen.parked)

    def glide(self, to: Point) -> None:
        start = self.at
        steps = max(8, min(60, int(math.dist(start, to) / 12)))
        for i in range(1, steps + 1):
            t = ease(i / steps)
            self.qmp.abs_to(Point(start.x + (to.x - start.x) * t, start.y + (to.y - start.y) * t))
            time.sleep(0.016)
        self.at = to

    def click(self) -> None:
        self.qmp.send([{"type": "btn", "data": {"down": True, "button": "left"}}])
        time.sleep(0.08)
        self.qmp.send([{"type": "btn", "data": {"down": False, "button": "left"}}])

    def _key(self, qcode: str, down: bool) -> None:
        self.qmp.send([{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": qcode}}}])

    def tap(self, k: Keystroke) -> None:
        if k.shift:
            self._key("shift", True)
        self._key(k.qcode, True)
        time.sleep(0.02)
        self._key(k.qcode, False)
        if k.shift:
            self._key("shift", False)
        time.sleep(0.045)  # human pace

    def type(self, text: str) -> None:
        for ch in text:
            k = CHAR2KEY.get(ch)
            if k is None:
                print(f"qmpinput: no key mapping for {ch!r}, skipping", file=sys.stderr)
                continue
            self.tap(k)


@dataclass(frozen=True)
class Glide:
    to: Point

    def run(self, inp: Input) -> None:
        inp.glide(self.to)


@dataclass(frozen=True)
class Move:
    to: Point

    def run(self, inp: Input) -> None:
        inp.move(self.to)


@dataclass(frozen=True)
class Park:
    def run(self, inp: Input) -> None:
        inp.park()


@dataclass(frozen=True)
class Click:
    def run(self, inp: Input) -> None:
        inp.click()


@dataclass(frozen=True)
class Type:
    text: str

    def run(self, inp: Input) -> None:
        inp.type(self.text)


@dataclass(frozen=True)
class Key:
    stroke: Keystroke

    def run(self, inp: Input) -> None:
        inp.tap(self.stroke)


@dataclass(frozen=True)
class Sleep:
    seconds: float

    def run(self, inp: Input) -> None:
        time.sleep(self.seconds)


ScriptCommand = Glide | Move | Park | Click | Type | Key | Sleep


def parse_point(arg: str) -> Point:
    x, y = arg.split()
    return Point(float(x), float(y))


def parse_key(arg: str) -> Key:
    name = arg.strip()
    if name not in NAMED:
        raise ValueError(f"unknown key name {name!r}")
    return Key(NAMED[name])


# Parsers for each command take the rest of the line after its name.
# They raise ValueError on a bad argument.
PARSERS: dict[str, Callable[[str], ScriptCommand]] = {
    "glide": lambda arg: Glide(parse_point(arg)),
    "move": lambda arg: Move(parse_point(arg)),
    "park": lambda _: Park(),
    "click": lambda _: Click(),
    "type": Type,
    "key": parse_key,
    "sleep": lambda arg: Sleep(float(arg)),
}


def parse_command(line: str) -> ScriptCommand:
    name, _, arg = line.partition(" ")
    parser = PARSERS.get(name)
    if parser is None:
        raise ValueError(f"unknown command {name!r}")
    return parser(arg)


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    screen = Screen(int(sys.argv[2]), int(sys.argv[3]))
    inp = Input(QMP(sys.argv[1], screen))
    for line in sys.stdin:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        try:
            command = parse_command(line)
        except ValueError as e:
            sys.exit(f"qmpinput: {line!r}: {e}")
        command.run(inp)
    inp.save()


if __name__ == "__main__":
    main()
