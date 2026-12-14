"""The text of the GitHub preset, which --write adds operations to and whose
write lines it sets the show lists of, without changing what is already there."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import Enum, StrEnum
from functools import cached_property
from typing import Self

from ..config import Operation, PresetFile
from ..editing import EntryText, FlowLine, Indent, block_end, entry_texts
from ..names import FieldPath, OperationGlob, OperationName
from .mutations import node_lookup
from .request import RestRequest, SpecKey, declared_keys, github_request
from .spec import Declarable, GitHubSpec

# The line that starts the API's operations, which --write splits into sections.
OPERATIONS_LINE = Indent.KEY.line("operations:")


@dataclass(frozen=True, eq=False)
class PresetEntry:
    lines: list[str]
    op: Operation

    @classmethod
    def of(cls, op: Operation) -> Self:
        """Returns a new entry on one line."""
        return cls([FlowLine.of(op).render()], op)

    @cached_property
    def rest(self) -> RestRequest | None:
        return RestRequest.of(self.op.request)

    @cached_property
    def key(self) -> SpecKey | None:
        """Returns what names its operation in GitHub's specs, or None for a request to another host."""
        return r.spec_key() if (r := github_request(self.op.request)) else None

    @cached_property
    def item(self) -> int:
        """Returns the index of the line that starts the operation, after its comments."""
        return next(i for i, line in enumerate(self.lines) if Indent.ITEM.starts_item(line))

    def showing(self, shown: tuple[FieldPath, ...]) -> PresetEntry | None:
        """Returns the entry with the show list, or None when it already shows
        that list or is not on one line.

        Errors when its show key is not last."""
        if self.op.show == shown:
            return None
        if (parsed := FlowLine.parse(self.lines[self.item], self.op.show)) is None:
            return None
        line = parsed.showing(shown)
        lines = self.lines.copy()
        lines[self.item] = line.render()
        return PresetEntry(lines, self.op.showing(line.show))


class Section(Enum):
    """A section of the GitHub preset's operations, by the comment that heads it."""

    READS = "# Reads"
    WRITES = "# Writes"
    NEW_TOKENS = "# New tokens, keys and sign-in"

    @classmethod
    def headed_by(cls, line: str) -> Section | None:
        return next((s for s in cls if s.value == line.strip()), None)

    @classmethod
    def started_by(cls, text: EntryText) -> Section | None:
        """Returns the section that the entry starts, if its lead heads one."""
        return next(filter(None, map(cls.headed_by, text.lead)), None)

    @property
    def asks(self) -> bool:
        """Whether its operations wait for the user, so that their approvals
        name their action and show their body."""
        return self is Section.WRITES

    def entry(self, o: Declarable) -> PresetEntry:
        """Returns the spec's operation as a new entry of the section."""
        return PresetEntry.of(o.asking() if self.asks else o.operation())


class Rule(StrEnum):
    """A rule of the GitHub preset whose operations choose an added operation's section."""

    READS = "github-reads"
    NEW_TOKENS = "github-new-tokens"

    def heading_line(self) -> str:
        return Indent.ENTRY.item(f"name: {self}")


@dataclass(frozen=True)
class PresetSection:
    """The text of a section of the GitHub preset's operations."""

    heading: list[str]
    entries: list[PresetEntry]

    def place(self, o: Declarable) -> int:
        """Returns where among the entries the operation goes: after every
        entry whose requests it takes, and before the first entry that takes
        its own, or else last. TestPresetPlainOperationsAreReachable checks the
        whole file.

        Errors when there is no such place."""
        after = max((i + 1 for i, e in enumerate(self.entries) if o.takes(e)), default=0)
        before = next((i for i, e in enumerate(self.entries) if o.taken_by(e)), len(self.entries))
        if after > before:
            raise SystemExit(f"{o.name} {o.request}: no place where the first match decides")
        return before

    def replace(self, changed: Mapping[PresetEntry, PresetEntry]) -> None:
        """Replaces each entry that changed maps to its new entry."""
        self.entries[:] = [changed.get(e, e) for e in self.entries]

    def lines(self) -> list[str]:
        return [*self.heading, *(line for e in self.entries for line in e.lines)]


def hidden(ops: list[Operation]) -> Iterator[str]:
    """Yields each REST operation whose requests an earlier one takes all of,
    since the first match decides (ADR 0019)."""
    earlier: list[tuple[OperationName, RestRequest]] = []
    for o in ops:
        if (r := RestRequest.of(o.request)) is None:
            continue
        if taker := next((name for name, e in earlier if e.takes(r)), None):
            yield f"{o.name}: {taker} comes first and takes its requests"
        earlier.append((o.name, r))


class GitHubPreset:
    """The text of docs/presets/github.yaml, split into the operations' sections
    and the lines around them."""

    def __init__(self, file: PresetFile) -> None:
        self.path, self.api, self.lookups = file.path, file.api.name, file.api.lookups
        lines = file.text.splitlines(keepends=True)
        start = lines.index(OPERATIONS_LINE) + 1
        end = block_end(lines, start, Indent.ITEM)
        self.before, self.after = lines[:start], lines[end:]
        self.sections = self._sections(entry_texts(lines[start:end]), file.operations)
        self.rules = {Rule(r.name): list(r.operation) for r in file.rules if r.name in Rule}

    def _sections(self, texts: list[EntryText], ops: tuple[Operation, ...]) -> dict[Section, PresetSection]:
        """Returns the operations block's sections in order.

        Errors when the block does not hold one entry per operation."""
        if len(texts) != len(ops):
            raise SystemExit(f"{self.path}: read {len(texts)} operations, but it declares {len(ops)}")
        sections: dict[Section, PresetSection] = {}
        section = Section.READS
        for text, op in zip(texts, ops, strict=True):
            if heading := Section.started_by(text):
                section = heading
                sections[section] = PresetSection(list(text.lead), [])
                lines = list(text.body)
            else:
                lines = [*text.lead, *text.body]
            sections.setdefault(section, PresetSection([], [])).entries.append(PresetEntry(lines, op))
        return sections

    def operations(self) -> list[Operation]:
        return [e.op for s in self.sections.values() for e in s.entries]

    def writes(self) -> list[PresetEntry]:
        return [e for section, s in self.sections.items() if section.asks for e in s.entries]

    def problems(self, spec: GitHubSpec) -> Iterator[str]:
        """Yields where the operations disagree with the specs, then each REST
        operation that an earlier one hides, then each operation that the
        preset lacks, then each write whose show list disagrees with the specs,
        then where a lookup breaks the schema, then what the node lookup does not name."""
        ops = self.operations()
        for o in ops:
            if r := github_request(o.request):
                yield from r.problems(o.name, spec)
        yield from hidden(ops)
        yield from spec.lacking(declared_keys(ops))
        for e in self.writes():
            if (found := spec.found(e.key)) and (problem := found.show_problem(e)):
                yield problem
        yield from spec.schema.broken_lookups(self.lookups)
        yield from spec.schema.unnamed_nodes(node_lookup(self.lookups))

    def matches(self, rule: Rule, name: OperationName) -> bool:
        return any(g.matches(self.api.qualify(name)) for g in self.rules[rule])

    def section_for(self, o: Declarable) -> Section:
        if o.reads() or self.matches(Rule.READS, o.name):
            return Section.READS
        if self.matches(Rule.NEW_TOKENS, o.name):
            return Section.NEW_TOKENS
        return Section.WRITES

    def add(self, o: Declarable) -> None:
        """Adds the operation to its section where the first match still
        decides (ADR 0019). A read that github-reads does not match is also
        added to that rule by name, so that it is approved.

        Errors when its section has no such place."""
        section = self.section_for(o)
        into = self.sections[section]
        into.entries.insert(into.place(o), section.entry(o))
        if section is Section.READS and not self.matches(Rule.READS, o.name):
            self.approve_read(o.name)

    def add_missing(self, spec: GitHubSpec) -> int:
        """Adds the specs' operations that the preset lacks, but the mutations
        left to be declared by hand, and returns how many it added."""
        missing = spec.missing(declared_keys(self.operations()))
        for o in missing:
            self.add(o)
        return len(missing)

    def respecified(self, spec: GitHubSpec) -> dict[PresetEntry, PresetEntry]:
        """Returns each one-line write whose show list differs from the spec's,
        mapped to the entry with the spec's list. Of the mutations, only the
        generated ones."""
        return {e: new for e in self.writes() if (found := spec.found(e.key)) and (new := found.respecified(e))}

    def show_bodies(self, spec: GitHubSpec) -> int:
        """Sets the show list of each one-line write to the body or input fields
        that the spec lets it show, replacing or removing a different one, and
        returns how many it changed."""
        changed = self.respecified(spec)
        for s in self.sections.values():
            s.replace(changed)
        return len(changed)

    def approve_read(self, name: OperationName) -> None:
        """Adds the read to the rule github-reads by its name."""
        qualified = self.api.qualify(name)
        start = self.after.index(Rule.READS.heading_line()) + 1
        self.after.insert(block_end(self.after, start, Indent.KEY), Indent.ITEM.item(qualified))
        self.rules[Rule.READS].append(OperationGlob(qualified))

    def write(self) -> None:
        text = [line for s in self.sections.values() for line in s.lines()]
        self.path.write_text("".join(self.before + text + self.after))
