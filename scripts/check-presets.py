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
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from enum import Enum, StrEnum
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


# The keys of a preset's operation that this script reads. httpproxy.APIConfig and
# httpproxy.Operation in internal/httpproxy own the schema.
class Request(TypedDict):
    method: NotRequired[str]
    host: NotRequired[str]
    path: NotRequired[str]
    graphql: NotRequired[dict[str, str]]


class Operation(TypedDict):
    name: str
    request: Request


class Preset(StrEnum):
    GITHUB = "github"
    SLACK = "slack"

    def file(self) -> Path:
        return PRESETS / f"{self}.yaml"

    def operations(self) -> list[Operation]:
        api = yaml.safe_load(self.file().read_text())["serve"]["http_apis"][0]
        ops: list[Operation] = api["operations"]
        return ops


def fetch(url: str) -> str:
    with urllib.request.urlopen(url) as r:
        body: bytes = r.read()
        return body.decode()


class OperationName(str):
    """An operation's name in its API, such as repos.getLatestRelease."""

    @classmethod
    def from_spec(cls, operation_id: str) -> Self:
        """Returns the name for GitHub's operation id, such as repos.getLatestRelease for repos/get-latest-release."""
        return cls(".".join(re.sub(r"-([a-z0-9])", lambda m: m.group(1).upper(), p) for p in operation_id.split("/")))

    def full(self) -> str:
        """Returns the name that a rule matches, such as github.repos.getLatestRelease (ADR 0020)."""
        return f"{Preset.GITHUB}.{self}"


# A path's segments, with None for each parameter.
type PathShape = tuple[str | None, ...]


class RequestKey(NamedTuple):
    """A method and a path shape, which name one REST operation whatever its
    parameters are called."""

    method: HTTPMethod
    shape: PathShape


class TemplatePath(str):
    """A path whose {name} segments are parameters, in a preset or in GitHub's spec."""

    def segments(self) -> tuple[str, ...]:
        return tuple(s for s in self.split("/") if s)

    def shape(self) -> PathShape:
        return tuple(None if s.startswith("{") else s for s in self.segments())

    def spec_spelling(self) -> str:
        """Returns the path as the spec spells it, with each {name*} written {name}."""
        return re.sub(r"\{([^}]+)\*\}", r"{\1}", self)

    def takes(self, other: TemplatePath) -> bool:
        """Checks whether a request to the other path, whatever its parameters
        hold, matches this path, as httpproxy.PathTemplate.match decides it. A
        {name} takes one segment, and a last {name*} one or more."""
        request = tuple(s or "x" for s in other.shape())
        template = self.shape()
        if self.endswith("*}"):
            fixed = template[:-1]
            return len(request) > len(fixed) and all(t in (None, s) for t, s in zip(fixed, request, strict=False))
        return len(request) == len(template) and all(t in (None, s) for t, s in zip(template, request, strict=True))


class RestRequest(NamedTuple):
    """A request to GitHub's REST API, as an operation describes it."""

    method: HTTPMethod
    path: TemplatePath

    def key(self) -> RequestKey:
        return RequestKey(self.method, self.path.shape())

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


def rest_request(r: Request) -> RestRequest | None:
    """Returns the operation's REST request, or None for a request to another
    host or protocol."""
    method, path = r.get("method"), r.get("path")
    if r.get("host") != GITHUB_API or method is None or path is None:
        return None
    return RestRequest(HTTPMethod(method), TemplatePath(path))


def github_request(r: Request) -> RestRequest | GraphQLRoot | None:
    """Returns the operation's request to GitHub's GraphQL or REST API, or None
    for a request to another host."""
    return GraphQLRoot.of(r) or rest_request(r)


def declared_keys(ops: Iterable[Operation]) -> set[RequestKey]:
    """Returns the REST operations that the GitHub preset's operations declare."""
    return {k for o in ops if (r := github_request(o["request"])) for k in r.rest_keys()}


@dataclass(frozen=True)
class SpecOperation:
    request: RestRequest
    name: OperationName
    # The spec's summary, such as "Create a deployment", as the approval's action.
    action: str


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


class Section(Enum):
    """A section of the GitHub preset's operations, by the comment that heads it."""

    READS = "# Reads"
    WRITES = "# Writes"
    NEW_TOKENS = "# New tokens and keys"

    @classmethod
    def heading(cls, line: str) -> Section | None:
        return next((s for s in cls if s.value == line.strip()), None)


class Rule(StrEnum):
    """A rule of the GitHub preset that decides where an operation goes."""

    READS = "github-reads"
    NEW_TOKENS = "github-new-tokens"

    def heading(self) -> str:
        return f"    - name: {self}\n"


# The indent of an operation, and of an operation glob of a rule.
ITEM = " " * 8 + "- "


@dataclass(eq=False)
class PresetEntry:
    """An operation of a preset, as its text and as its keys."""

    lines: list[str]
    op: Operation
    section: Section
    # The blank line and comment that head its section, when it is the section's first.
    head: list[str] = field(default_factory=list[str])

    def rest(self) -> RestRequest | None:
        return rest_request(self.op["request"])


class GitHubPreset:
    """The text of docs/presets/github.yaml, which --write adds operations to
    without changing what is already there."""

    def __init__(self, path: Path) -> None:
        self.path = path
        lines = path.read_text().splitlines(keepends=True)
        data = yaml.safe_load("".join(lines))
        start = lines.index("      operations:\n") + 1
        end = next(i for i in range(start, len(lines)) if lines[i].strip() and not lines[i].startswith(" " * 8))
        while not lines[end - 1].strip():
            end -= 1
        self.before, self.after = lines[:start], lines[end:]
        self.entries = self._entries(lines[start:end], data["serve"]["http_apis"][0]["operations"])
        self.rules: dict[Rule, list[str]] = {
            Rule(r["name"]): r["operation"] for r in data["serve"]["rules"] if r["name"] in Rule
        }

    def _entries(self, lines: list[str], ops: list[Operation]) -> list[PresetEntry]:
        """Returns the operations block's entries, in the order of ops. Errors
        when the block does not hold one entry per operation."""
        entries: list[PresetEntry] = []
        pending: list[str] = []
        section = Section.READS
        for line in lines:
            if line.startswith(ITEM):
                if heading := next(filter(None, map(Section.heading, pending)), None):
                    section = heading
                    entries.append(PresetEntry([line], ops[len(entries)], section, head=pending))
                else:
                    entries.append(PresetEntry(pending + [line], ops[len(entries)], section))
            elif line.startswith(" " * 10):
                entries[-1].lines.extend(pending + [line])
            else:
                pending.append(line)
                continue
            pending = []
        entries[-1].lines.extend(pending)
        if len(entries) != len(ops):
            raise SystemExit(f"{self.path}: read {len(entries)} operations, but it declares {len(ops)}")
        return entries

    def matches(self, rule: Rule, name: OperationName) -> bool:
        return any(fnmatch.fnmatchcase(name.full(), g) for g in self.rules[rule])

    def section_for(self, o: SpecOperation) -> Section:
        if o.request.method is HTTPMethod.GET or self.matches(Rule.READS, o.name):
            return Section.READS
        if self.matches(Rule.NEW_TOKENS, o.name):
            return Section.NEW_TOKENS
        return Section.WRITES

    def add(self, o: SpecOperation) -> None:
        """Adds the operation to its section, after every operation whose
        requests it would take and before every operation that would take its
        own, so the first match still decides (ADR 0019).

        Errors when its section has no such place."""
        section = self.section_for(o)
        last = [e for e in self.entries if e.section is section][-1]
        taker = next((e for e in self.entries if (r := e.rest()) and r.takes(o.request)), None)
        new = PresetEntry([self.line(o, section)], self.op(o), section)
        if taker is not None and taker.section is section:
            new.head, taker.head = taker.head, []
            self.entries.insert(self.entries.index(taker), new)
        else:
            self.entries.insert(self.entries.index(last) + 1, new)
        later = self.entries[self.entries.index(new) + 1 :]
        if (taker is not None and taker not in later) or any((r := e.rest()) and o.request.takes(r) for e in later):
            raise SystemExit(f"{o.name} {o.request.method} {o.request.path}: no place where the first match decides")
        if section is Section.READS and not self.matches(Rule.READS, o.name):
            self.approve_read(o.name)

    @staticmethod
    def line(o: SpecOperation, section: Section) -> str:
        r = o.request
        fields = f'name: {o.name}, request: {{method: {r.method}, host: {GITHUB_API}, path: "{r.path}"}}'
        if section is Section.WRITES:
            fields += f", action: {json.dumps(o.action)}"
        return f"{ITEM}{{{fields}}}\n"

    @staticmethod
    def op(o: SpecOperation) -> Operation:
        return {"name": o.name, "request": {"method": o.request.method, "host": GITHUB_API, "path": o.request.path}}

    def approve_read(self, name: OperationName) -> None:
        """Adds the read to the rule github-reads by its name."""
        start = self.after.index(Rule.READS.heading())
        end = next(
            (i for i in range(start + 1, len(self.after)) if not self.after[i].startswith(" " * 6)), len(self.after)
        )
        self.after.insert(end, f"{ITEM}{name.full()}\n")
        self.rules[Rule.READS].append(name.full())

    def write(self) -> None:
        text = [line for e in self.entries for line in e.head + e.lines]
        self.path.write_text("".join(self.before + text + self.after))


def add_github(spec: GitHubSpec) -> int:
    """Adds the REST operations that the GitHub preset lacks, and returns how
    many it added."""
    preset = GitHubPreset(Preset.GITHUB.file())
    missing = spec.missing(declared_keys(e.op for e in preset.entries))
    # The most literal paths first, so that each one finds its place among the
    # others as it would among operations already declared.
    for o in sorted(missing, key=lambda o: (o.request.path.segments(), o.request.method)):
        preset.add(o)
    preset.write()
    return len(missing)


parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--write", action="store_true", help="Adds the REST operations that the GitHub preset lacks")
args = parser.parse_args()

github_spec = GitHubSpec.fetch()
if args.write:
    print(f"github: added {add_github(github_spec)} operations", file=sys.stderr)
CHECKS: dict[Preset, Callable[[list[Operation]], Iterator[str]]] = {
    Preset.GITHUB: github_spec.problems,
    Preset.SLACK: check_slack,
}
problems = [f"{preset} {problem}" for preset, check in CHECKS.items() for problem in check(preset.operations())]
if problems:
    print("\n".join(problems))
    sys.exit(1)
