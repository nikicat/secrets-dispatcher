#!/usr/bin/env python3
"""Checks docs/presets against the services' published specs (ADR 0019).

For GitHub, it checks that the REST spec has each operation's method and path,
and that a path parameter the spec marks x-multi-segment is written {name*}.
It also checks that the spec's operation id for them matches the operation's
name, that the GraphQL schema has each mutation, and that the preset declares
every operation of the REST spec, and that each REST write whose spec gives
it a JSON body shows some of its fields (ADR 0019). The git and OAuth
endpoints on github.com, GraphQL queries and the names of graphql.*
operations are not checked, nor are the REST APIs in preview, which the spec
does not have yet. For Slack, it checks that each method has a page
in Slack's method reference and that the name is the method.

Prints each problem and exits 1 when it prints any. With --write, it first adds
the REST operations that the GitHub preset lacks, and sets each one-line REST
write's show list to the fields of its body, except secret and bulk ones. Needs
network access and PyYAML.

    scripts/check-presets.py [--write]
"""

import argparse
import fnmatch
import itertools
import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import Enum, IntEnum, StrEnum, auto
from functools import cached_property, reduce
from http import HTTPMethod
from operator import getitem
from pathlib import Path
from typing import Any, Literal, NamedTuple, NotRequired, Self, TypedDict, TypeIs, cast

import yaml

GITHUB_REST = (
    "https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json"
)
GITHUB_GRAPHQL = "https://raw.githubusercontent.com/octokit/graphql-schema/main/schema.json"
GITHUB_API = "api.github.com"
# The first path segments of GitHub APIs in preview, which the REST spec does not
# have yet, such as event streams (docs.github.com/integrations/how-tos/using-github-event-streams).
PREVIEW_ROOTS = frozenset({"event-subscriptions"})
SLACK_METHOD_PAGE = "https://docs.slack.dev/reference/methods/"
PRESETS = Path(__file__).resolve().parent.parent / "docs" / "presets"


class FieldPath(str):
    """A field that an approval shows, such as title or input.body (approval.FieldPath)."""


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
    show: NotRequired[list[FieldPath]]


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
    """Stands for a parameter in a PathShape, whatever its name, and whether it
    is written {name} or {name*}."""

    PARAM = auto()


type PathShape = tuple[str | AnyParam, ...]


class FreshValue:
    """A parameter's value in a sample request, which no literal segment spells."""


type RequestParts = tuple[str | FreshValue, ...]


class LiteralSegment(str):
    """A segment of a path template that a request spells as it is."""

    def shape(self) -> str | AnyParam:
        return str(self)

    def match(self, left: RequestParts) -> RequestParts | None:
        """Returns the request's parts left after the segment takes its parts
        from the start, or None when it does not match them."""
        return left[1:] if left and left[0] == self else None

    def samples(self, spans: range) -> list[RequestParts]:
        """Returns the parts that the segment stands for in sample requests."""
        return [(self,)]

    def follows(self, spec: Segment) -> bool:
        """Checks whether the segment spells the spec's segment in its place."""
        return self == spec


@dataclass(frozen=True)
class ParamSegment:
    """A {name} segment of a path template, which takes one segment."""

    name: str

    def __str__(self) -> str:
        return f"{{{self.name}}}"

    def shape(self) -> str | AnyParam:
        return AnyParam.PARAM

    def match(self, left: RequestParts) -> RequestParts | None:
        return left[1:] if left else None

    def samples(self, spans: range) -> list[RequestParts]:
        return [(FreshValue(),)]

    def follows(self, spec: Segment) -> bool:
        return self == spec


@dataclass(frozen=True)
class RestSegment(ParamSegment):
    """A {name*} segment of a path template, which takes one or more segments."""

    # How many segments follow it in its path.
    after: int

    def __str__(self) -> str:
        return f"{{{self.name}*}}"

    def match(self, left: RequestParts) -> RequestParts | None:
        """Takes all but the last self.after parts, at least one."""
        n = len(left) - self.after
        return left[n:] if n >= 1 else None

    def samples(self, spans: range) -> list[RequestParts]:
        """Returns one sample for each count of segments in spans."""
        return [tuple(FreshValue() for _ in range(n)) for n in spans]

    def follows(self, spec: Segment) -> bool:
        """A {name*} may stand for a parameter that the spec leaves one segment."""
        return spec in (self, ParamSegment(self.name))


type Segment = LiteralSegment | ParamSegment | RestSegment
type Segments = tuple[Segment, ...]

PARAM_SEGMENT = re.compile(r"\{(?P<name>[^{}*]+)(?P<rest>\*?)\}")


def parse_segment(text: str, after: int) -> Segment:
    """Returns the segment, which the given number of segments follow in its path."""
    if m := PARAM_SEGMENT.fullmatch(text):
        return RestSegment(m["name"], after) if m["rest"] else ParamSegment(m["name"])
    return LiteralSegment(text)


class RequestKey(NamedTuple):
    """Names one REST operation, whatever its parameters are called."""

    method: HTTPMethod
    shape: PathShape


class TemplatePath(str):
    """A path whose {name} segments are parameters, in a preset or in GitHub's spec."""

    @classmethod
    def from_spec(cls, path: str, multi_segment: frozenset[str]) -> Self:
        """Returns the spec's path with each parameter that takes several segments written {name*}."""
        return cls(PARAM_SEGMENT.sub(lambda m: f"{{{m['name']}*}}" if m["name"] in multi_segment else m[0], path))

    @cached_property
    def segments(self) -> Segments:
        """Errors when the path holds two {name*}, as httpproxy.PathTemplate does."""
        parts = [s for s in self.split("/") if s]
        segments = tuple(parse_segment(s, len(parts) - 1 - i) for i, s in enumerate(parts))
        if sum(bool(m and m["rest"]) for m in map(PARAM_SEGMENT.fullmatch, parts)) > 1:
            raise SystemExit(f"{self}: a path may hold only one {{name*}}")
        return segments

    def in_preview(self) -> bool:
        """Checks whether the path is under one of PREVIEW_ROOTS."""
        return self.split("/")[1] in PREVIEW_ROOTS

    def shape(self) -> PathShape:
        return tuple(s.shape() for s in self.segments)

    def follows(self, spec: TemplatePath) -> bool:
        """Checks whether the path spells the spec's, where a {name*} may stand
        for a {name}."""
        return len(self.segments) == len(spec.segments) and all(
            s.follows(t) for s, t in zip(self.segments, spec.segments, strict=True)
        )

    def matches(self, left: RequestParts) -> bool:
        """Checks whether a request with the given parts matches the path, as
        httpproxy.PathTemplate.match decides it (ADR 0019)."""
        for s in self.segments:
            rest = s.match(left)
            if rest is None:
                return False
            left = rest
        return not left

    def takes(self, other: TemplatePath) -> bool:
        """Checks whether every request to the other path, whatever plain values
        its parameters hold, matches this path."""
        # Past one more segment than this path has, no answer changes.
        spans = range(1, len(self.segments) + 2)
        requests = itertools.product(*(s.samples(spans) for s in other.segments))
        return all(self.matches(tuple(itertools.chain.from_iterable(r))) for r in requests)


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
            if not self.path.in_preview():
                yield f"{name}: no {self.method} {self.path}"
        elif found.name != name or not self.path.follows(found.request.path):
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
    # The top-level fields of its JSON body that an approval may show.
    shown: tuple[FieldPath, ...]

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
        if not section.asks:
            return PresetEntry.of(FlowLine.of(op, ()), op)
        return PresetEntry.of(FlowLine.of({**op, "action": Quoted(self.action())}, self.shown), op)


# Keys that combine schemas. A body may hold the properties of each schema they
# list, shown in this order.
COMBINATIONS: tuple[Literal["allOf", "oneOf", "anyOf"], ...] = ("allOf", "oneOf", "anyOf")
# Secret and bulk body fields, which a generated write shows only when the spec
# lists their values (ADR 0019).
HIDDEN_FIELDS: frozenset[FieldPath] = frozenset(
    map(
        FieldPath,
        [
            # Secrets, and the webhook config that holds one.
            *[
                "secret",
                "encrypted_value",
                "access_token",
                "vcs_password",
                "oidc_token",
                "password",
                "credentials",
                "config",
            ],
            # Bulk content.
            *[
                "content",
                "tree",
                "manifests",
                "armored_public_key",
                "key",
                "signature",
                "sarif",
                "bundle",
                "output",
                "text",
            ],
        ],
    )
)


# The parts of GitHub's REST spec that this script reads, as OpenAPI names them.
Reference = TypedDict("Reference", {"$ref": str})


class Schema(TypedDict, total=False):
    properties: dict[str, Schema | Reference]
    enum: list[object]
    allOf: list[Schema | Reference]
    oneOf: list[Schema | Reference]
    anyOf: list[Schema | Reference]


class MediaType(TypedDict, total=False):
    schema: Schema | Reference


class RequestBody(TypedDict, total=False):
    content: dict[str, MediaType]


SpecParameter = TypedDict("SpecParameter", {"name": str, "in": str, "x-multi-segment": NotRequired[bool]})


class SpecOp(TypedDict):
    operationId: str
    summary: NotRequired[str]
    parameters: NotRequired[list[SpecParameter | Reference]]
    requestBody: NotRequired[RequestBody | Reference]


def is_reference(value: object) -> TypeIs[Reference]:
    return isinstance(value, dict) and "$ref" in value


def is_operation(value: object) -> TypeIs[SpecOp]:
    """Checks whether a value of a path item is an operation, not one of its other keys."""
    return isinstance(value, dict) and "operationId" in value


@dataclass(frozen=True)
class RestSpec:
    """GitHub's REST spec, as its JSON."""

    doc: dict[str, Any]

    def resolved[T](self, value: T | Reference) -> T:
        """Returns the value, or the component that its $ref names."""
        if not is_reference(value):
            return value
        component = reduce(getitem, value["$ref"].removeprefix("#/").split("/"), self.doc)
        return self.resolved(cast("T | Reference", component))

    def multi_segment(self, op: SpecOp) -> frozenset[str]:
        """Returns the names of the operation's path parameters that take
        several segments, which GitHub marks x-multi-segment."""
        params = map(self.resolved, op.get("parameters", []))
        return frozenset(p["name"] for p in params if p["in"] == "path" and p.get("x-multi-segment"))

    def shows(self, name: FieldPath, field: Schema | Reference) -> bool:
        """Checks whether an approval may show the body field. A field in HIDDEN_FIELDS
        is shown only when the spec lists its values, as a reaction's content does."""
        return name not in HIDDEN_FIELDS or "enum" in self.resolved(field)

    def properties(self, schema: Schema | Reference) -> Iterator[FieldPath]:
        """Yields the names of the schema's properties that an approval may show,
        with those of the schemas it combines. A name may repeat."""
        resolved = self.resolved(schema)
        for name, field in resolved.get("properties", {}).items():
            if self.shows(FieldPath(name), field):
                yield FieldPath(name)
        for key in COMBINATIONS:
            for combined in resolved.get(key, []):
                yield from self.properties(combined)

    def shown_fields(self, op: SpecOp) -> tuple[FieldPath, ...]:
        """Returns the top-level fields of the operation's JSON body that an
        approval may show, or none when it has no JSON body."""
        match self.resolved(op.get("requestBody", RequestBody())):
            case {"content": {"application/json": {"schema": schema}}}:
                return tuple(dict.fromkeys(self.properties(schema)))
        return ()

    def operation(self, path: str, method: str, op: SpecOp) -> SpecOperation:
        return SpecOperation(
            RestRequest(HTTPMethod(method.upper()), TemplatePath.from_spec(path, self.multi_segment(op))),
            OperationName.from_spec(op["operationId"]),
            op.get("summary", "").strip().removesuffix("."),
            self.shown_fields(op),
        )

    def operations(self) -> dict[RequestKey, SpecOperation]:
        """Returns the operations by their request key."""
        ops = (
            self.operation(path, method, op)
            for path, methods in self.doc["paths"].items()
            for method, op in methods.items()
            if is_operation(op)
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
        return cls(RestSpec(json.loads(fetch(GITHUB_REST))).operations(), graphql_mutations())

    def found(self, e: PresetEntry) -> SpecOperation | None:
        """Returns the spec's operation for the REST entry."""
        return self.rest.get(e.rest.key()) if e.rest else None

    def unshown(self, e: PresetEntry) -> tuple[FieldPath, ...]:
        """Returns the fields that the spec gives the REST entry's body, when the
        entry shows none."""
        found = self.found(e)
        return found.shown if found and e.show is None else ()

    def missing(self, declared: set[RequestKey]) -> list[SpecOperation]:
        """Returns the spec's REST operations that are not declared."""
        return [o for key, o in self.rest.items() if key not in declared]

    def problems(self, preset: GitHubPreset) -> Iterator[str]:
        """Yields where the GitHub preset's operations disagree with the spec,
        then each REST operation that the preset lacks, then each write that
        shows none of its body's fields."""
        ops = preset.operations()
        for o in ops:
            if r := github_request(o["request"]):
                yield from r.problems(o["name"], self)
        for found in self.missing(declared_keys(ops)):
            yield f"{found.name}: not declared, the spec has {found.request.method} {found.request.path}"
        for e in preset.writes():
            if fields := self.unshown(e):
                yield f"{e.op['name']}: shows no field of its body, the spec has {', '.join(fields)}"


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


def flow_keys(fields: Mapping[str, object]) -> str:
    """Returns the fields as the keys of a YAML flow mapping on one line, without its braces."""
    text = yaml.dump(fields, Dumper=FlowDumper, default_flow_style=True, sort_keys=False, width=sys.maxsize)
    return text.removesuffix("\n").removeprefix("{").removesuffix("}")


@dataclass(frozen=True)
class FlowLine:
    """An operation's line as --write writes it: a YAML flow mapping on one line, with the show key last."""

    # The mapping's keys before show, as the line spells them.
    head: str
    show: tuple[FieldPath, ...]

    @classmethod
    def of(cls, fields: Mapping[str, object], show: tuple[FieldPath, ...]) -> Self:
        return cls(flow_keys(fields), show)

    @classmethod
    def parse(cls, line: str, show: tuple[FieldPath, ...] | None) -> Self | None:
        """Returns the operation's line, given the show list that the preset gives
        it, or None when the line is not a flow mapping on one line.

        Errors when the show key is not last."""
        text = line.strip()
        if not (text.startswith("- {") and text.endswith("}")):
            return None
        keys = text.removeprefix("- {").removesuffix("}")
        if show is None:
            return cls(keys, ())
        if not keys.endswith(tail := f", {cls.show_key(show)}"):
            raise SystemExit(f"{text}: --write needs the show key last")
        return cls(keys.removesuffix(tail), show)

    @staticmethod
    def show_key(show: tuple[FieldPath, ...]) -> str:
        return flow_keys({"show": list(show)})

    def showing(self, show: tuple[FieldPath, ...]) -> FlowLine:
        return FlowLine(self.head, show)

    def operation(self, op: Operation) -> Operation:
        """Returns the operation with the line's show list, or with no show key when the list is empty."""
        shown = op.copy()
        shown.pop("show", None)
        if self.show:
            shown["show"] = list(self.show)
        return shown

    def render(self) -> str:
        keys = [self.head, self.show_key(self.show)] if self.show else [self.head]
        return Indent.ITEM.item(f"{{{', '.join(keys)}}}")


class Section(Enum):
    """A section of the GitHub preset's operations, by the comment that heads it."""

    READS = "# Reads"
    WRITES = "# Writes"
    NEW_TOKENS = "# New tokens and keys"

    @classmethod
    def headed_by(cls, line: str) -> Section | None:
        return next((s for s in cls if s.value == line.strip()), None)

    @property
    def asks(self) -> bool:
        """Whether its operations wait for the user, so that their approvals
        name their action and show their body."""
        return self is Section.WRITES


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


@dataclass(frozen=True, eq=False)
class PresetEntry:
    lines: list[str]
    op: Operation

    @classmethod
    def of(cls, line: FlowLine, op: Operation) -> Self:
        """Returns a new entry of the line, whose operation shows what the line shows."""
        return cls([line.render()], line.operation(op))

    @cached_property
    def rest(self) -> RestRequest | None:
        return RestRequest.of(self.op["request"])

    @cached_property
    def show(self) -> tuple[FieldPath, ...] | None:
        """Returns the operation's show list, or None when it has no show key."""
        return tuple(self.op["show"]) if "show" in self.op else None

    @cached_property
    def item(self) -> int:
        """Returns the index of the line that starts the operation, after its comments."""
        return next(i for i, line in enumerate(self.lines) if Indent.ITEM.starts_item(line))

    def respecified(self, found: SpecOperation) -> PresetEntry | None:
        """Returns the entry with the show list that the spec gives it, or None
        when it already shows that list or is not on one line.

        Errors when its show key is not last."""
        if (self.show or ()) == found.shown:
            return None
        if (parsed := FlowLine.parse(self.lines[self.item], self.show)) is None:
            return None
        line = parsed.showing(found.shown)
        lines = self.lines.copy()
        lines[self.item] = line.render()
        return PresetEntry(lines, line.operation(self.op))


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

    def replace(self, changed: Mapping[PresetEntry, PresetEntry]) -> None:
        """Replaces each entry that changed maps to its new entry."""
        self.entries[:] = [changed.get(e, e) for e in self.entries]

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

    def writes(self) -> list[PresetEntry]:
        return [e for section, s in self.sections.items() if section.asks for e in s.entries]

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
        for o in missing:
            self.add(o)
        return len(missing)

    def respecified(self, spec: GitHubSpec) -> dict[PresetEntry, PresetEntry]:
        """Returns each one-line REST write whose show list differs from the
        spec's, mapped to the entry with the spec's list."""
        return {e: new for e in self.writes() if (found := spec.found(e)) and (new := e.respecified(found))}

    def show_bodies(self, spec: GitHubSpec) -> int:
        """Sets the show list of each one-line REST write to the body fields that
        the spec lets it show, replacing or removing a different one, and returns
        how many it changed."""
        changed = self.respecified(spec)
        for s in self.sections.values():
            s.replace(changed)
        return len(changed)

    def approve_read(self, name: OperationName) -> None:
        """Adds the read to the rule github-reads by its name."""
        start = self.after.index(Rule.READS.heading_line()) + 1
        self.after.insert(block_end(self.after, start, Indent.KEY), Indent.ITEM.item(self.api.qualify(name)))
        self.rules[Rule.READS].append(self.api.qualify(name))

    def write(self) -> None:
        text = [line for s in self.sections.values() for line in s.lines()]
        self.path.write_text("".join(self.before + text + self.after))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--write",
        action="store_true",
        help="Adds the REST operations that the GitHub preset lacks and sets the show lists of one-line writes",
    )
    args = parser.parse_args()

    github_spec = GitHubSpec.fetch()
    if args.write:
        github = GitHubPreset(Preset.GITHUB.load())
        print(f"github: added {github.add_missing(github_spec)} operations", file=sys.stderr)
        print(f"github: showed the body of {github.show_bodies(github_spec)} operations", file=sys.stderr)
        github.write()
    checks: dict[Preset, Callable[[PresetFile], Iterator[str]]] = {
        Preset.GITHUB: lambda f: github_spec.problems(GitHubPreset(f)),
        Preset.SLACK: lambda f: check_slack(f.operations),
    }
    problems = [f"{preset} {problem}" for preset, check in checks.items() for problem in check(preset.load())]
    if problems:
        print("\n".join(problems))
        sys.exit(1)


if __name__ == "__main__":
    main()
