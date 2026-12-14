#!/usr/bin/env python3
"""Checks docs/presets against the services' published specs (ADR 0019).

For GitHub, it checks that the REST spec has each operation's method and path.
It also checks that the spec's operation id for them matches the operation's
name, that the GraphQL schema has each mutation, and that the preset declares
every operation of the REST spec. The git and OAuth endpoints on github.com,
GraphQL queries and the names of graphql.* operations are not checked. For
Slack, it checks that each method has a page in Slack's method reference and
that the name is the method.

Prints each problem and exits 1 when it prints any. With --write, it first adds
the REST operations that the GitHub preset lacks. Needs network access and
PyYAML.

    scripts/check-presets.py [--write]
"""

import argparse
import fnmatch
import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import Enum, IntEnum, StrEnum, auto
from functools import cached_property
from http import HTTPMethod
from pathlib import Path
from typing import NamedTuple, NotRequired, Self, TypedDict

import yaml

GITHUB_REST = (
    "https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json"
)
GITHUB_GRAPHQL = "https://raw.githubusercontent.com/octokit/graphql-schema/main/schema.json"
GITHUB_API = "api.github.com"
SLACK_METHOD_PAGE = "https://docs.slack.dev/reference/methods/"
PRESETS = Path(__file__).resolve().parent.parent / "docs" / "presets"


# The keys of a preset that this script reads. httpproxy.APIConfig,
# httpproxy.Operation and approval.ConfigRule in internal own the schema.
class Request(TypedDict):
    method: NotRequired[str]
    host: NotRequired[str]
    path: NotRequired[str]
    graphql: NotRequired[dict[str, str]]


class Operation(TypedDict):
    name: str
    request: Request


class HTTPAPI(TypedDict):
    name: str
    operations: list[Operation]


class RuleConfig(TypedDict):
    name: str
    operation: NotRequired[str | list[str]]


class Serve(TypedDict):
    http_apis: list[HTTPAPI]
    rules: NotRequired[list[RuleConfig]]


class PresetConfig(TypedDict):
    serve: Serve


class OperationName(str):
    """An operation's name in its API, such as repos.getLatestRelease."""

    @classmethod
    def from_spec(cls, operation_id: str) -> Self:
        """Returns the name for GitHub's operation id, such as repos.getLatestRelease for repos/get-latest-release."""
        return cls(".".join(re.sub(r"-([a-z0-9])", lambda m: m.group(1).upper(), p) for p in operation_id.split("/")))


class APIName(str):
    """The name of a preset's API, such as github."""

    def qualify(self, name: OperationName) -> str:
        """Returns the name that a rule matches, such as github.repos.getLatestRelease (ADR 0020)."""
        return f"{self}.{name}"


@dataclass(frozen=True)
class PresetFile:
    """A preset's file, as its text and as the values this script reads from it."""

    path: Path
    text: str
    api: APIName
    operations: list[Operation]
    # Each rule's operation globs, by the rule's name.
    rules: dict[str, list[str]]


class Preset(StrEnum):
    GITHUB = "github"
    SLACK = "slack"

    def load(self) -> PresetFile:
        path = PRESETS / f"{self}.yaml"
        text = path.read_text()
        config: PresetConfig = yaml.safe_load(text)
        api = config["serve"]["http_apis"][0]
        rules = {r["name"]: globs(r) for r in config["serve"].get("rules", [])}
        return PresetFile(path, text, APIName(api["name"]), api["operations"], rules)


def globs(r: RuleConfig) -> list[str]:
    """Returns the rule's operation globs. A rule may give one as a string, and
    a rule without any decides every operation."""
    operation = r.get("operation", "*")
    return [operation] if isinstance(operation, str) else operation


def fetch(url: str) -> str:
    with urllib.request.urlopen(url) as r:
        body: bytes = r.read()
        return body.decode()


class AnyParam(Enum):
    """Stands for a parameter in a PathShape, whatever its name and kind."""

    PARAM = auto()


type PathShape = tuple[str | AnyParam, ...]


class LiteralSegment(str):
    """A segment of a path template that a request spells as it is."""

    def shape(self) -> str | AnyParam:
        return str(self)

    def spec(self) -> str:
        return self

    def sort_key(self) -> tuple[bool, str]:
        return False, self

    def take(self, other: Segments) -> Segments | None:
        """Returns the other path's segments left after this one takes the
        first, or None when it does not take every request to it."""
        return other[1:] if other and other[0].taken_by_literal(self) else None

    def taken_by_literal(self, literal: LiteralSegment) -> bool:
        return self == literal

    def taken_by_param(self) -> bool:
        return True


@dataclass(frozen=True)
class ParamSegment:
    """A {name} segment of a path template, which takes one segment."""

    name: str

    def __str__(self) -> str:
        return f"{{{self.name}}}"

    def shape(self) -> str | AnyParam:
        return AnyParam.PARAM

    def spec(self) -> str:
        return f"{{{self.name}}}"

    def sort_key(self) -> tuple[bool, str]:
        return True, str(self)

    def take(self, other: Segments) -> Segments | None:
        return other[1:] if other and other[0].taken_by_param() else None

    def taken_by_literal(self, literal: LiteralSegment) -> bool:
        return False

    def taken_by_param(self) -> bool:
        return True


class RestSegment(ParamSegment):
    """A last {name*} segment of a path template, which takes one or more segments."""

    def __str__(self) -> str:
        return f"{{{self.name}*}}"

    def take(self, other: Segments) -> Segments | None:
        return () if other else None

    def taken_by_param(self) -> bool:
        return False


type Segment = LiteralSegment | ParamSegment | RestSegment
type Segments = tuple[Segment, ...]

PARAM_SEGMENT = re.compile(r"\{(?P<name>[^{}*]+)(?P<rest>\*?)\}")


def parse_segment(text: str) -> Segment:
    if m := PARAM_SEGMENT.fullmatch(text):
        return RestSegment(m["name"]) if m["rest"] else ParamSegment(m["name"])
    return LiteralSegment(text)


class RequestKey(NamedTuple):
    """Names one REST operation, whatever its parameters are called."""

    method: HTTPMethod
    shape: PathShape


class TemplatePath(str):
    """A path whose {name} segments are parameters, in a preset or in GitHub's spec."""

    @cached_property
    def segments(self) -> Segments:
        return tuple(parse_segment(s) for s in self.split("/") if s)

    def shape(self) -> PathShape:
        return tuple(s.shape() for s in self.segments)

    def spec_spelling(self) -> str:
        """Returns the path as the spec spells it, with each {name*} written {name}."""
        return "/" + "/".join(s.spec() for s in self.segments)

    def literals_first(self) -> tuple[tuple[bool, str], ...]:
        """Returns a sort key that puts literal segments before parameters at each position."""
        return tuple(s.sort_key() for s in self.segments)

    def takes(self, other: TemplatePath) -> bool:
        """Checks whether every request to the other path, whatever plain values
        its parameters hold, matches this path, as httpproxy.PathTemplate.match
        decides it (ADR 0019)."""
        left = other.segments
        for s in self.segments:
            rest = s.take(left)
            if rest is None:
                return False
            left = rest
        return not left


class RestRequest(NamedTuple):
    """A request to GitHub's REST API, as an operation describes it."""

    method: HTTPMethod
    path: TemplatePath

    @classmethod
    def of(cls, r: Request) -> Self | None:
        """Returns the operation's REST request, or None for a request to another
        host or protocol."""
        method, path = r.get("method"), r.get("path")
        if r.get("host") != GITHUB_API or method is None or path is None:
            return None
        return cls(HTTPMethod(method), TemplatePath(path))

    def key(self) -> RequestKey:
        return RequestKey(self.method, self.path.shape())

    def config(self) -> Request:
        """Returns the request as the preset writes it."""
        return {"method": self.method.value, "host": GITHUB_API, "path": Quoted(self.path)}

    def takes(self, other: RestRequest) -> bool:
        """Checks whether the other request, whatever its parameters hold, matches this one."""
        return self.method is other.method and self.path.takes(other.path)

    def rest_keys(self) -> frozenset[RequestKey]:
        return frozenset({self.key()})

    def problems(self, name: str, spec: GitHubSpec) -> Iterator[str]:
        """Yields where the spec disagrees with the operation of this name."""
        found = spec.rest.get(self.key())
        if not found:
            yield f"{name}: no {self.method} {self.path}"
        elif (found.request.path, found.name) != (self.path.spec_spelling(), name):
            yield f"{name} {self.path}: the spec has {found.name} {found.request.path}"


class RootType(StrEnum):
    """A GraphQL operation type, which names the root type of the fields it calls."""

    QUERY = "query"
    MUTATION = "mutation"


class GraphQLRoot(NamedTuple):
    """A root field of GitHub's GraphQL schema, as an operation calls it."""

    type: RootType
    field: str

    @classmethod
    def of(cls, r: Request) -> Self | None:
        """Returns the operation's root field, or None for a request of another protocol.

        Errors when the request names other than one query or mutation."""
        if (graphql := r.get("graphql")) is None:
            return None
        ((op_type, field),) = graphql.items()
        return cls(RootType(op_type), field)

    def rest_keys(self) -> frozenset[RequestKey]:
        return frozenset()

    def problems(self, name: str, spec: GitHubSpec) -> Iterator[str]:
        """Yields where the schema disagrees with the operation of this name."""
        if self.type is RootType.MUTATION and self.field not in spec.mutations:
            yield f"{name}: no mutation {self.field}"


def github_request(r: Request) -> RestRequest | GraphQLRoot | None:
    """Returns the operation's request to GitHub's GraphQL or REST API, or None
    for a request to another host."""
    return GraphQLRoot.of(r) or RestRequest.of(r)


def declared_keys(ops: Iterable[Operation]) -> set[RequestKey]:
    """Returns the REST operations that the GitHub preset's operations declare."""
    return {k for o in ops if (r := github_request(o["request"])) for k in r.rest_keys()}


# The most characters of an action (ADR 0021).
MAX_ACTION = 40
# The scope that ends a summary, such as " for an organization". The target
# names it, by the path's parameters.
SUMMARY_SCOPE = re.compile(
    r" (?:for|in|from) (?:an?|the) (?:organization|org|repository|enterprise|user|app|authenticated (?:user|app))"
    r"(?=(?: \(Legacy\))?$)"
)
ARTICLE = re.compile(r"\b(?:an?|the) ")
# A leading verb in the third person, such as Updates.
THIRD_PERSON = re.compile(r"^(\w*[^\Ws])s\b")
ABBREVIATIONS = {
    "organizations": "orgs",
    "organization": "org",
    "repositories": "repos",
    "repository": "repo",
    "pull requests": "PRs",
    "pull request": "PR",
    "configurations": "configs",
    "configuration": "config",
}
ABBREVIATED = re.compile(rf"\b(?:{'|'.join(ABBREVIATIONS)})\b")


@dataclass(frozen=True)
class SpecOperation:
    request: RestRequest
    name: OperationName
    # The spec's summary, such as "Create a deployment".
    summary: str

    def action(self) -> str:
        """Returns the approval's action: the summary shortened, such as
        "Create deployment" for "Create a deployment".

        Errors when it is longer than MAX_ACTION characters."""
        action = THIRD_PERSON.sub(r"\1", ARTICLE.sub("", SUMMARY_SCOPE.sub("", self.summary)))
        action = ABBREVIATED.sub(lambda m: ABBREVIATIONS[m[0]], action)
        if len(action) > MAX_ACTION:
            raise SystemExit(
                f"{self.name}: the action {action!r} is longer than {MAX_ACTION} characters;"
                " declare the operation by hand with a shorter action"
            )
        return action

    def entry(self, section: Section) -> PresetEntry:
        """Returns the operation as an entry of the section."""
        op: Operation = {"name": self.name, "request": self.request.config()}
        fields = {**op, "action": Quoted(self.action())} if section is Section.WRITES else op
        return PresetEntry([Indent.ITEM.item(flow(fields))], op)


def rest_operations() -> dict[RequestKey, SpecOperation]:
    """Returns GitHub's REST operations by their request key."""
    ops = (
        SpecOperation(
            RestRequest(HTTPMethod(method.upper()), TemplatePath(path)),
            OperationName.from_spec(op["operationId"]),
            op.get("summary", "").strip().removesuffix("."),
        )
        for path, methods in json.loads(fetch(GITHUB_REST))["paths"].items()
        for method, op in methods.items()
        if isinstance(op, dict) and "operationId" in op
    )
    return {o.request.key(): o for o in ops}


def graphql_mutations() -> frozenset[str]:
    """Returns the names of GitHub's GraphQL mutations.

    Errors when the schema has no mutation type."""
    schema = json.loads(fetch(GITHUB_GRAPHQL))["__schema"]
    name = schema["mutationType"]["name"]
    for t in schema["types"]:
        if t["name"] == name:
            return frozenset(f["name"] for f in t["fields"])
    raise SystemExit(f"{GITHUB_GRAPHQL} has no mutation type {name}")


@dataclass(frozen=True)
class GitHubSpec:
    """GitHub's REST spec and GraphQL schema, which the GitHub preset follows."""

    rest: dict[RequestKey, SpecOperation]
    mutations: frozenset[str]

    @classmethod
    def fetch(cls) -> Self:
        return cls(rest_operations(), graphql_mutations())

    def missing(self, declared: set[RequestKey]) -> list[SpecOperation]:
        """Returns the spec's REST operations that are not declared."""
        return [o for key, o in self.rest.items() if key not in declared]

    def problems(self, ops: list[Operation]) -> Iterator[str]:
        """Yields where the GitHub preset's operations disagree with the spec,
        then each REST operation that the preset lacks."""
        for o in ops:
            if r := github_request(o["request"]):
                yield from r.problems(o["name"], self)
        for found in self.missing(declared_keys(ops)):
            yield f"{found.name}: not declared, the spec has {found.request.method} {found.request.path}"


def check_slack(ops: list[Operation]) -> Iterator[str]:
    for o in ops:
        method = o["request"].get("path", "").removeprefix("/api/")
        if method != o["name"]:
            yield f"{o['name']}: the method is {method}"
        url = SLACK_METHOD_PAGE + method
        try:
            fetch(url)
        except urllib.error.HTTPError as e:
            yield f"{o['name']}: {url} answers {e.code}"


class Quoted(str):
    """A string that the preset writes in double quotes."""


class FlowDumper(yaml.SafeDumper):
    pass


# A str subclass such as OperationName is written as a str.
FlowDumper.add_multi_representer(str, yaml.SafeDumper.represent_str)
FlowDumper.add_representer(Quoted, lambda d, v: d.represent_scalar("tag:yaml.org,2002:str", v, style='"'))


def flow(fields: Mapping[str, object]) -> str:
    """Returns the fields as a YAML flow mapping on one line."""
    text = yaml.dump(fields, Dumper=FlowDumper, default_flow_style=True, sort_keys=False, width=sys.maxsize)
    return text.removesuffix("\n")


class Section(Enum):
    """A section of the GitHub preset's operations, by the comment that heads it."""

    READS = "# Reads"
    WRITES = "# Writes"
    NEW_TOKENS = "# New tokens and keys"

    @classmethod
    def headed_by(cls, line: str) -> Section | None:
        return next((s for s in cls if s.value == line.strip()), None)


class Rule(StrEnum):
    """A rule of the GitHub preset whose operations choose an added operation's section."""

    READS = "github-reads"
    NEW_TOKENS = "github-new-tokens"

    def heading_line(self) -> str:
        return Indent.ENTRY.item(f"name: {self}")


class Indent(IntEnum):
    """The indents of the GitHub preset's lines that --write reads or writes."""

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
class PresetEntry:
    lines: list[str]
    op: Operation

    @cached_property
    def rest(self) -> RestRequest | None:
        return RestRequest.of(self.op["request"])


@dataclass(frozen=True)
class EntryText:
    """The lines of an operation, with the comments and blank lines before it."""

    lead: list[str]
    body: list[str]

    def section(self) -> Section | None:
        """Returns the section that the entry starts, if its lead heads one."""
        return next(filter(None, map(Section.headed_by, self.lead)), None)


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


@dataclass(frozen=True)
class PresetSection:
    """The text of a section of the GitHub preset's operations."""

    heading: list[str]
    entries: list[PresetEntry]

    def place(self, o: SpecOperation) -> int:
        """Returns where among the entries the operation goes: after every
        entry whose requests it takes, and before the first entry that takes
        its own. TestPresetPlainOperationsAreReachable checks the whole file.

        Errors when there is no such place."""
        rests = [e.rest for e in self.entries]
        after = max((i + 1 for i, r in enumerate(rests) if r and o.request.takes(r)), default=0)
        before = next((i for i, r in enumerate(rests) if r and r.takes(o.request)), len(rests))
        if after > before:
            raise SystemExit(f"{o.name} {o.request.method} {o.request.path}: no place where the first match decides")
        return before

    def lines(self) -> list[str]:
        return [*self.heading, *(line for e in self.entries for line in e.lines)]


class GitHubPreset:
    """The text of docs/presets/github.yaml, which --write adds operations to
    without changing what is already there."""

    def __init__(self, file: PresetFile) -> None:
        self.path, self.api = file.path, file.api
        lines = file.text.splitlines(keepends=True)
        start = lines.index(Indent.KEY.line("operations:")) + 1
        end = block_end(lines, start, Indent.ITEM)
        self.before, self.after = lines[:start], lines[end:]
        self.sections = self._sections(entry_texts(lines[start:end]), file.operations)
        self.rules = {Rule(name): list(globs) for name, globs in file.rules.items() if name in Rule}

    def _sections(self, texts: list[EntryText], ops: list[Operation]) -> dict[Section, PresetSection]:
        """Returns the operations block's sections in order.

        Errors when the block does not hold one entry per operation."""
        if len(texts) != len(ops):
            raise SystemExit(f"{self.path}: read {len(texts)} operations, but it declares {len(ops)}")
        sections: dict[Section, PresetSection] = {}
        section = Section.READS
        for text, op in zip(texts, ops, strict=True):
            if heading := text.section():
                section = heading
                sections[section] = PresetSection(text.lead, [])
                lines = text.body
            else:
                lines = [*text.lead, *text.body]
            sections.setdefault(section, PresetSection([], [])).entries.append(PresetEntry(lines, op))
        return sections

    def operations(self) -> list[Operation]:
        return [e.op for s in self.sections.values() for e in s.entries]

    def matches(self, rule: Rule, name: OperationName) -> bool:
        return any(fnmatch.fnmatchcase(self.api.qualify(name), g) for g in self.rules[rule])

    def section_for(self, o: SpecOperation) -> Section:
        if o.request.method is HTTPMethod.GET or self.matches(Rule.READS, o.name):
            return Section.READS
        if self.matches(Rule.NEW_TOKENS, o.name):
            return Section.NEW_TOKENS
        return Section.WRITES

    def add(self, o: SpecOperation) -> None:
        """Adds the operation to its section where the first match still
        decides (ADR 0019). A read that github-reads does not match is also
        added to that rule by name, so that it is approved.

        Errors when its section has no such place."""
        section = self.section_for(o)
        into = self.sections[section]
        into.entries.insert(into.place(o), o.entry(section))
        if section is Section.READS and not self.matches(Rule.READS, o.name):
            self.approve_read(o.name)

    def add_missing(self, spec: GitHubSpec) -> int:
        """Adds the spec's REST operations that the preset lacks, and returns
        how many it added."""
        missing = spec.missing(declared_keys(self.operations()))
        # Each path is added before any path that takes it.
        for o in sorted(missing, key=lambda o: (o.request.path.literals_first(), o.request.method)):
            self.add(o)
        return len(missing)

    def approve_read(self, name: OperationName) -> None:
        """Adds the read to the rule github-reads by its name."""
        start = self.after.index(Rule.READS.heading_line()) + 1
        self.after.insert(block_end(self.after, start, Indent.KEY), Indent.ITEM.item(self.api.qualify(name)))
        self.rules[Rule.READS].append(self.api.qualify(name))

    def write(self) -> None:
        text = [line for s in self.sections.values() for line in s.lines()]
        self.path.write_text("".join(self.before + text + self.after))


parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--write", action="store_true", help="Adds the REST operations that the GitHub preset lacks")
args = parser.parse_args()

github_spec = GitHubSpec.fetch()
files = {preset: preset.load() for preset in Preset}
operations = {preset: f.operations for preset, f in files.items()}
if args.write:
    github = GitHubPreset(files[Preset.GITHUB])
    print(f"github: added {github.add_missing(github_spec)} operations", file=sys.stderr)
    github.write()
    operations[Preset.GITHUB] = github.operations()
CHECKS: dict[Preset, Callable[[list[Operation]], Iterator[str]]] = {
    Preset.GITHUB: github_spec.problems,
    Preset.SLACK: check_slack,
}
problems = [f"{preset} {problem}" for preset, check in CHECKS.items() for problem in check(operations[preset])]
if problems:
    print("\n".join(problems))
    sys.exit(1)
