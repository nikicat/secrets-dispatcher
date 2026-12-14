"""Models of a preset file's operations and rules, as httpproxy.APIConfig,
httpproxy.Operation and approval.ConfigRule in internal define them."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from http import HTTPMethod
from pathlib import Path
from typing import Annotated, Self

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, PlainValidator, TypeAdapter

from .actions import Action
from .names import APIName, FieldPath, Host, LookupName, OperationName, RootType, Template
from .paths import TemplatePath

PRESETS = Path(__file__).resolve().parents[2] / "docs" / "presets"


STRING = TypeAdapter(str)
# A fragment of a GraphQL query, by the type it names, such as "... on Issue".
FRAGMENT = re.compile(r"\.\.\. on (\w+)")


def text[T: str](kind: Callable[[str], T]) -> PlainValidator:
    """Returns a validator that reads a string as the kind.

    Errors when YAML gives other than a string, as it does for an unquoted on or 1."""
    return PlainValidator(lambda value: kind(STRING.validate_python(value)))


def listed(value: object) -> object:
    """Returns a single glob as a list of it."""
    return [value] if isinstance(value, str) else value


class Model(BaseModel):
    model_config = ConfigDict(frozen=True)


class Request(Model):
    """The requests that an operation covers: one protocol key and where the request goes."""

    method: HTTPMethod | None = None
    host: Annotated[Host, text(Host)] | None = None
    path: Annotated[TemplatePath, text(TemplatePath)] | None = None
    graphql: dict[RootType, str] | None = None


class Shown(Model):
    """The show list of an operation, which --write writes last on its line."""

    show: tuple[Annotated[FieldPath, text(FieldPath)], ...] | None = None


class Operation(Shown):
    """An operation that an API declares (ADR 0019)."""

    name: Annotated[OperationName, text(OperationName)]
    request: Request
    action: Annotated[Action, text(Action)] | None = None
    target: Annotated[Template, text(Template)] | None = None

    def showing(self, show: tuple[FieldPath, ...]) -> Operation:
        """Returns the operation with the show list, or with none when the list is empty."""
        return self.model_copy(update={"show": show or None})


class RuleConfig(Model):
    """A trust rule, by the operations it decides. One without any decides every operation."""

    name: str
    operation: Annotated[tuple[str, ...], BeforeValidator(listed)] = ("*",)


class PlainLookupRequest(Model):
    """A lookup's plain HTTP request, such as GitHub's /repositories/{repository_id}."""

    model_config = ConfigDict(extra="forbid")

    method: HTTPMethod
    host: Annotated[Host, text(Host)] | None = None
    path: Annotated[TemplatePath, text(TemplatePath)]
    query: tuple[str, ...] = ()

    def fragment_types(self) -> tuple[str, ...]:
        return ()


class GraphQLLookupRequest(Model):
    """A lookup's GraphQL query, as its document."""

    model_config = ConfigDict(extra="forbid")

    host: Annotated[Host, text(Host)] | None = None
    graphql: str

    def fragment_types(self) -> tuple[str, ...]:
        """Returns the types that the query's fragments name, such as Issue for "... on Issue"."""
        return tuple(FRAGMENT.findall(self.graphql))


class Lookup(Model):
    """A request whose answer a template or an alias reads, by its params (ADR 0021)."""

    params: tuple[str, ...]
    request: PlainLookupRequest | GraphQLLookupRequest
    format: str


class Alias(Model):
    """A path prefix that the API reads as another, which a lookup names (ADR 0019).
    It declares no operation, so the spec check reads none of its paths."""

    host: Annotated[Host, text(Host)] | None = None
    prefix: Annotated[TemplatePath, text(TemplatePath)]
    lookup: Annotated[LookupName, text(LookupName)]
    as_: Annotated[TemplatePath, text(TemplatePath)] = Field(alias="as")


class HTTPAPI(Model):
    name: Annotated[APIName, text(APIName)]
    lookups: dict[Annotated[LookupName, text(LookupName)], Lookup] = {}
    aliases: tuple[Alias, ...] = ()
    operations: tuple[Operation, ...]


class Serve(Model):
    http_apis: tuple[HTTPAPI, ...]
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
        """Errors when the text declares no HTTP API."""
        serve = PresetConfig.model_validate(yaml.safe_load(text)).serve
        return cls(path, text, serve.http_apis[0], serve.rules)

    @property
    def operations(self) -> tuple[Operation, ...]:
        return self.api.operations


class Preset(StrEnum):
    """A preset that the checks cover, by the name of its file in docs/presets."""

    GITHUB = "github"
    SLACK = "slack"

    def load(self) -> PresetFile:
        return PresetFile.read(PRESETS / f"{self}.yaml")
