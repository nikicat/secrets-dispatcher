"""Line-level editing of a preset file, which --write uses to add and change
operations without rewriting the rest of the text."""

import sys
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from typing import Self

import yaml

from .actions import Action
from .config import Operation, Shown
from .names import FieldPath
from .paths import TemplatePath

YAML_STR = "tag:yaml.org,2002:str"
# How an operation's line on one line starts and ends, after its indent.
FLOW_START, FLOW_END = "- {", "}"


class FlowDumper(yaml.SafeDumper):
    """Writes the values of a preset's models: a path or an action in double quotes,
    other strings plain, and tuples as lists."""


# A str subclass such as OperationName is written as a str.
FlowDumper.add_multi_representer(str, yaml.SafeDumper.represent_str)
FlowDumper.add_representer(tuple, yaml.SafeDumper.represent_list)
for quoted in (TemplatePath, Action):
    FlowDumper.add_representer(quoted, lambda d, v: d.represent_scalar(YAML_STR, v, style='"'))


def flow_keys(fields: Mapping[str, object]) -> str:
    """Returns the fields as the keys of a YAML flow mapping on one line, without its braces."""
    text = yaml.dump(fields, Dumper=FlowDumper, default_flow_style=True, sort_keys=False, width=sys.maxsize)
    return text.removesuffix("\n").removeprefix("{").removesuffix("}")


class Indent(IntEnum):
    """The indents of a preset's lines that --write reads or writes."""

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
        return self.line(f"- {text}")

    def indents(self, line: str) -> bool:
        return line.startswith(self.spaces)

    def starts_item(self, line: str) -> bool:
        return line.startswith(f"{self.spaces}- ")


@dataclass(frozen=True)
class FlowLine:
    """An operation's line as --write writes it: a YAML flow mapping on one line, with the show key last."""

    # The mapping's keys before show, as the line spells them.
    head: str
    show: tuple[FieldPath, ...]

    @classmethod
    def of(cls, op: Operation) -> Self:
        return cls(flow_keys(op.showing(()).model_dump(exclude_none=True)), op.show or ())

    @classmethod
    def parse(cls, line: str, show: tuple[FieldPath, ...] | None) -> Self | None:
        """Returns the operation's line, given the show list that the preset gives
        it, or None when the line is not a flow mapping on one line.

        Errors when the show key is not last."""
        text = line.strip()
        if not (text.startswith(FLOW_START) and text.endswith(FLOW_END)):
            return None
        keys = text.removeprefix(FLOW_START).removesuffix(FLOW_END)
        if show is None:
            return cls(keys, ())
        if not keys.endswith(tail := f", {cls.show_key(show)}"):
            raise SystemExit(f"{text}: --write needs the show key last")
        return cls(keys.removesuffix(tail), show)

    @staticmethod
    def show_key(show: tuple[FieldPath, ...]) -> str:
        return flow_keys(Shown(show=show).model_dump())

    def showing(self, show: tuple[FieldPath, ...]) -> FlowLine:
        return FlowLine(self.head, show)

    def operation(self, op: Operation) -> Operation:
        """Returns the operation with the line's show list."""
        return op.showing(self.show)

    def render(self) -> str:
        keys = [self.head, self.show_key(self.show)] if self.show else [self.head]
        return Indent.ITEM.item(f"{{{', '.join(keys)}}}")


def block_end(lines: list[str], start: int, indent: Indent) -> int:
    """Returns the end of the block that starts at start: the lines that the
    indent indents, with the blank lines among them."""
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

    lead: list[str]
    body: list[str]


def entry_texts(lines: list[str]) -> list[EntryText]:
    """Splits the operations block into the text of each operation."""
    texts: list[EntryText] = []
    pending: list[str] = []
    for line in lines:
        if Indent.ITEM.starts_item(line):
            texts.append(EntryText(pending, [line]))
        elif Indent.ITEM_KEY.indents(line):
            texts[-1].body.extend([*pending, line])
        else:
            pending.append(line)
            continue
        pending = []
    texts[-1].body.extend(pending)
    return texts
