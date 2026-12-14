"""Models of a preset file's operations and rules, as httpproxy.APIConfig,
httpproxy.Operation and approval.ConfigRule in internal define them."""

from dataclasses import dataclass
from enum import StrEnum
from http import HTTPMethod
from pathlib import Path
from typing import Annotated, Protocol, Self

import yaml
from graphql import DocumentNode, GraphQLSyntaxError, parse
from pydantic import BeforeValidator, ConfigDict, Field, PlainValidator, RootModel, TypeAdapter, model_validator

from .actions import Action
from .model import Model
from .names import APIName, FieldPath, Host, LookupName, OperationGlob, OperationName, RootType, Template, Text
from .paths import TemplatePath

PRESETS = Path(__file__).resolve().parents[2] / "docs" / "presets"

GRAPHQL_SOURCE = TypeAdapter(Text)


def graphql_document(source: object) -> DocumentNode:
    """Errors when the source is not a string of GraphQL, as an error that pydantic reports."""
    try:
        return parse(GRAPHQL_SOURCE.validate_python(source))
    except GraphQLSyntaxError as e:
        raise ValueError(e.message) from e


def listed(value: object) -> object:
    """Returns a single glob as a list of it."""
    return [value] if isinstance(value, str) else value


def empty_if_null(value: object) -> object:
    """Returns YAML's null as an empty list."""
    return () if value is None else value


class Variant(Model):
    """A variant of a union of models, which errors on a key that it does not
    declare, so that a value parses as one variant only."""

    model_config = ConfigDict(extra="forbid")


class RootField(RootModel[dict[RootType, str]]):
    """A GraphQL root field by its operation type, such as {mutation: addComment},
    whose name may be a glob (ADR 0019)."""

    model_config = Model.model_config

    @model_validator(mode="after")
    def one(self) -> Self:
        """Errors when it names other than one operation type."""
        if len(self.root) != 1:
            raise ValueError("graphql must name one operation type")
        return self

    @property
    def type(self) -> RootType:
        return next(iter(self.root))

    @property
    def field(self) -> str:
        return next(iter(self.root.values()))


class RequestReader[T](Protocol):
    """Reads an operation's request, by its protocol key (ADR 0019)."""

    def plain(self, r: PlainRequest) -> T: ...

    def graphql(self, r: GraphQLRequest) -> T: ...

    def git(self, r: GitRequest) -> T: ...


class PlainRequest(Variant):
    method: HTTPMethod
    host: Host | None = None
    path: TemplatePath

    def read[T](self, reader: RequestReader[T]) -> T:
        return reader.plain(self)


class GraphQLRequest(Variant):
    host: Host | None = None
    path: TemplatePath | None = None
    graphql: RootField

    def read[T](self, reader: RequestReader[T]) -> T:
        return reader.graphql(self)


class GitService(StrEnum):
    """A git service that an operation covers (ADR 0019)."""

    FETCH = "fetch"
    PUSH = "push"


class GitRequest(Variant):
    host: Host | None = None
    path: TemplatePath | None = None
    git: GitService

    def read[T](self, reader: RequestReader[T]) -> T:
        return reader.git(self)


# The requests that an operation covers, by its one protocol key (ADR 0019).
type Request = PlainRequest | GraphQLRequest | GitRequest


class Shown(Model):
    """The show list of an operation, which --write writes last on its line."""

    show: Annotated[tuple[FieldPath, ...], BeforeValidator(empty_if_null)] = ()


class Operation(Shown):
    """An operation that an API declares (ADR 0019)."""

    name: OperationName
    request: Request
    action: Action | None = None
    target: Template | None = None

    def showing(self, show: tuple[FieldPath, ...]) -> Operation:
        return self.model_copy(update={"show": show})

    def asking(self, action: Action, show: tuple[FieldPath, ...]) -> Operation:
        """Returns the operation as a write, whose approval names the action and shows the fields."""
        return self.model_copy(update={"action": action, "show": show})


class RuleConfig(Model):
    """A trust rule, by the operations it decides. One without any decides every operation."""

    name: str
    operation: Annotated[tuple[OperationGlob, ...], BeforeValidator(listed)] = (OperationGlob("*"),)


class PlainLookupRequest(Variant):
    """A lookup's plain HTTP request, such as GitHub's /repositories/{repository_id}."""

    method: HTTPMethod
    host: Host | None = None
    path: TemplatePath
    query: tuple[str, ...] = ()

    def document(self) -> DocumentNode:
        """Returns an empty document, which selects no type."""
        return DocumentNode(definitions=())


class GraphQLLookupRequest(Variant):
    """A lookup's GraphQL query, as its document."""

    host: Host | None = None
    graphql: Annotated[DocumentNode, PlainValidator(graphql_document)]

    def document(self) -> DocumentNode:
        return self.graphql


class Lookup(Model):
    """A request that turns ids into a name that an approval or an alias can use (ADR 0021)."""

    params: tuple[str, ...]
    request: PlainLookupRequest | GraphQLLookupRequest
    format: Template


class Alias(Model):
    """A path prefix that the API reads as the path that a lookup answers for its parameters (ADR 0019)."""

    host: Host | None = None
    prefix: TemplatePath
    lookup: LookupName
    as_: TemplatePath = Field(alias="as")


class HTTPAPI(Model):
    name: APIName
    lookups: dict[LookupName, Lookup] = Field(default_factory=dict)
    aliases: tuple[Alias, ...] = ()
    operations: tuple[Operation, ...]


class Serve(Model):
    http_apis: tuple[HTTPAPI]
    rules: tuple[RuleConfig, ...] = ()


class PresetConfig(Model):
    serve: Serve


@dataclass(frozen=True)
class PresetFile:
    """A preset's file, as its text and as the values that the checks read from it."""

    path: Path
    text: str
    api: HTTPAPI
    rules: tuple[RuleConfig, ...]

    @classmethod
    def read(cls, path: Path) -> Self:
        return cls.parse(path, path.read_text())

    @classmethod
    def parse(cls, path: Path, text: str) -> Self:
        """Errors when the text is not a preset of one HTTP API, as a pydantic ValidationError."""
        serve = PresetConfig.model_validate(yaml.safe_load(text)).serve
        (api,) = serve.http_apis
        return cls(path, text, api, serve.rules)

    @property
    def operations(self) -> tuple[Operation, ...]:
        return self.api.operations


class Preset(StrEnum):
    """A preset that the checks cover, by the name of its file in docs/presets."""

    GITHUB = "github"
    SLACK = "slack"

    def load(self) -> PresetFile:
        return PresetFile.read(PRESETS / f"{self}.yaml")
