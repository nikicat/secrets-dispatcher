"""Models of a preset file's operations and rules, as httpproxy.APIConfig,
httpproxy.Operation and approval.ConfigRule in internal define them."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from http import HTTPMethod
from pathlib import Path
from typing import Annotated, Self

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, PlainValidator, TypeAdapter

from .actions import Action
from .names import APIName, FieldPath, Host, OperationName, RootType
from .paths import TemplatePath

PRESETS = Path(__file__).resolve().parents[2] / "docs" / "presets"


STRING = TypeAdapter(str)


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

    def showing(self, show: tuple[FieldPath, ...]) -> Operation:
        """Returns the operation with the show list, or with none when the list is empty."""
        return Operation(name=self.name, request=self.request, action=self.action, show=show or None)


class RuleConfig(Model):
    """A trust rule, by the operations it decides. One without any decides every operation."""

    name: str
    operation: Annotated[tuple[str, ...], BeforeValidator(listed)] = ("*",)


class HTTPAPI(Model):
    name: Annotated[APIName, text(APIName)]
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
    api: APIName
    operations: tuple[Operation, ...]
    rules: tuple[RuleConfig, ...]

    @classmethod
    def read(cls, path: Path) -> Self:
        """Errors when the file declares no HTTP API."""
        text = path.read_text()
        serve = PresetConfig.model_validate(yaml.safe_load(text)).serve
        api = serve.http_apis[0]
        return cls(path, text, api.name, api.operations, serve.rules)


class Preset(StrEnum):
    """A preset that the checks cover, by the name of its file in docs/presets."""

    GITHUB = "github"
    SLACK = "slack"

    def load(self) -> PresetFile:
        return PresetFile.read(PRESETS / f"{self}.yaml")
