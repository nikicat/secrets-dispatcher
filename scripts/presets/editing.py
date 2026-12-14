"""Line-level editing of a preset file, so that its hand-written text and
comments stay as they are."""

import sys
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from typing import ClassVar, Self

import yaml

from .actions import Action
from .config import Operation, Shown
from .names import FieldPath
from .paths import TemplatePath

ITEM_MARK = "- "  # starts an item of a YAML block sequence


class FlowDumper(yaml.SafeDumper):
    """Writes the values of a preset's models: a path or an action in double quotes,
    other strings plain, and tuples as lists."""


FlowDumper.add_multi_representer(str, yaml.SafeDumper.represent_str)
FlowDumper.add_representer(tuple, yaml.SafeDumper.represent_list)
for quoted in (TemplatePath, Action):
    FlowDumper.add_representer(
        quoted, lambda d, v: d.represent_scalar(yaml.resolver.BaseResolver.DEFAULT_SCALAR_TAG, v, style='"')
    )


class Indent(IntEnum):
    """The indents of a preset's lines."""

    ENTRY = 4  # an API or a rule
    KEY = 6  # a key of an API or a rule
    ITEM = 8  # an operation, or a rule's operation glob
    ITEM_KEY = 10  # a further key of an operation

    @property
    def spaces(self) -> str:
        return " " * self

    def line(self, text: str) -> str:
        return f"{self.spaces}{text}\n"

    def item(self, text: str) -> str:
        return self.line(ITEM_MARK + text)

    def indents(self, line: str) -> bool:
        return line.startswith(self.spaces)

    def starts_item(self, line: str) -> bool:
        return line.startswith(self.spaces + ITEM_MARK)


@dataclass(frozen=True)
class FlowLine:
    """An operation's line: a YAML flow mapping on one line, with the show key last."""

    OPEN: ClassVar[str] = "{"
    CLOSE: ClassVar[str] = "}"
    SEPARATOR: ClassVar[str] = ", "

    # The mapping's keys before show, as the line spells them.
    head: str
    show: tuple[FieldPath, ...]

    @classmethod
    def keys(cls, fields: Mapping[str, object]) -> str:
        """Returns the fields as the keys of a flow mapping on one line, without its braces."""
        text = yaml.dump(fields, Dumper=FlowDumper, default_flow_style=True, sort_keys=False, width=sys.maxsize)
        return text.removesuffix("\n").removeprefix(cls.OPEN).removesuffix(cls.CLOSE)

    @classmethod
    def of(cls, op: Operation) -> Self:
        return cls(cls.keys(op.showing(()).model_dump(exclude_defaults=True)), op.show)

    @classmethod
    def parse(cls, line: str, show: tuple[FieldPath, ...]) -> Self | None:
        """Returns the operation's line, given the show list that the preset gives
        it, or None when the line is not a flow mapping on one line.

        Errors when the show key is not last."""
        text = line.strip()
        start = ITEM_MARK + cls.OPEN
        if not (text.startswith(start) and text.endswith(cls.CLOSE)):
            return None
        keys = text.removeprefix(start).removesuffix(cls.CLOSE)
        if not show:
            return cls(keys, show)
        if not keys.endswith(tail := cls.SEPARATOR + cls.show_key(show)):
            raise SystemExit(f"{text}: --write needs the show key last")
        return cls(keys.removesuffix(tail), show)

    @classmethod
    def show_key(cls, show: tuple[FieldPath, ...]) -> str:
        return cls.keys(Shown(show=show).model_dump())

    def showing(self, show: tuple[FieldPath, ...]) -> FlowLine:
        return FlowLine(self.head, show)

    def render(self) -> str:
        keys = [self.head, self.show_key(self.show)] if self.show else [self.head]
        return Indent.ITEM.item(self.OPEN + self.SEPARATOR.join(keys) + self.CLOSE)


def block_end(lines: list[str], start: int, indent: Indent) -> int:
    """Returns the index after the last line, from the given start, that the
    indent indents. Blank lines between such lines belong to the block."""
    end = start
    for i in range(start, len(lines)):
        if indent.indents(lines[i]):
            end = i + 1
        elif lines[i].strip():
            break
    return end


@dataclass(frozen=True)
class EntryText:
    """The lines of an operation, with the comments and blank lines before it."""

    lead: tuple[str, ...]
    body: tuple[str, ...]


def entry_texts(lines: list[str]) -> list[EntryText]:
    """Splits the operations block into the text of each operation."""
    texts: list[EntryText] = []
    lead: list[str] = []
    body: list[str] = []
    pending: list[str] = []
    for line in lines:
        if Indent.ITEM.starts_item(line):
            if body:
                texts.append(EntryText(tuple(lead), tuple(body)))
            lead, body = pending, [line]
        elif Indent.ITEM_KEY.indents(line):
            body += [*pending, line]
        else:
            pending.append(line)
            continue
        pending = []
    texts.append(EntryText(tuple(lead), (*body, *pending)))
    return texts
