"""Models of the parts of an OpenAPI description that the GitHub check reads, as GitHub's REST spec writes them."""

from collections.abc import Iterator
from enum import StrEnum
from http import HTTPMethod
from typing import Annotated, ClassVar, NamedTuple

from pydantic import AfterValidator, Discriminator, Field, JsonValue, RootModel, Tag, model_validator

from .actions import Summary
from .model import Model
from .names import FieldName, FieldPath, OperationName

REF = "$ref"
JSON = "application/json"


class Form(StrEnum):
    """Whether a value is written in place or as a $ref to a component."""

    INLINE = "inline"
    REF = "ref"


def form(value: object) -> Form:
    """Tells a $ref from a value written in place, raw or parsed."""
    match value:
        case dict():
            return Form.REF if REF in value else Form.INLINE
        case ComponentRef():
            return Form.REF
    return Form.INLINE


class ComponentRef(Model):
    """A $ref to a component of the spec's own kind."""

    PREFIX: ClassVar[str]

    ref: str = Field(alias=REF)

    @model_validator(mode="after")
    def local(self) -> ComponentRef:
        """Errors when the $ref names another document or another kind of component."""
        if not self.ref.startswith(self.PREFIX):
            raise ValueError(f"{self.ref} is not under {self.PREFIX}")
        return self

    @property
    def name(self) -> str:
        return self.ref.removeprefix(self.PREFIX)


class Property(NamedTuple):
    """A property of a body's schema, by its name."""

    name: FieldName
    schema: Schema

    def path(self) -> FieldPath:
        """Returns the path of the property at the top of a body."""
        return FieldPath(self.name)

    def lists_values(self) -> bool:
        """Checks whether the spec lists the values that the property may hold."""
        return self.schema.enum is not None


class Schema(Model):
    properties: dict[FieldName, SchemaOrRef] = Field(default_factory=dict)
    enum: list[JsonValue] | None = None
    # The schemas that it combines, whose properties a body may hold too.
    all_of: tuple[SchemaOrRef, ...] = Field((), alias="allOf")
    one_of: tuple[SchemaOrRef, ...] = Field((), alias="oneOf")
    any_of: tuple[SchemaOrRef, ...] = Field((), alias="anyOf")

    def resolve(self, components: Components) -> Schema:
        return self

    def body_fields(self, components: Components) -> Iterator[Property]:
        """Yields the schema's properties, then those of the schemas it combines. A name may repeat."""
        for name, field in self.properties.items():
            yield Property(name, field.resolve(components))
        for combined in (*self.all_of, *self.one_of, *self.any_of):
            yield from combined.resolve(components).body_fields(components)


class SchemaRef(ComponentRef):
    PREFIX = "#/components/schemas/"

    def resolve(self, components: Components) -> Schema:
        return components.schemas[self.name].resolve(components)


type SchemaOrRef = Annotated[
    Annotated[SchemaRef, Tag(Form.REF)] | Annotated[Schema, Tag(Form.INLINE)], Discriminator(form)
]


class Location(StrEnum):
    """Where a parameter goes in a request."""

    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"


class Parameter(Model):
    name: str
    location: Location = Field(alias="in")
    # GitHub's mark of a path parameter that takes several segments.
    multi_segment: bool = Field(False, alias="x-multi-segment")

    def resolve(self, components: Components) -> Parameter:
        return self

    def takes_segments(self) -> bool:
        """Checks whether the parameter is in the path and takes several segments."""
        return self.location is Location.PATH and self.multi_segment


class ParameterRef(ComponentRef):
    PREFIX = "#/components/parameters/"

    def resolve(self, components: Components) -> Parameter:
        return components.parameters[self.name].resolve(components)


type ParameterOrRef = Annotated[
    Annotated[ParameterRef, Tag(Form.REF)] | Annotated[Parameter, Tag(Form.INLINE)], Discriminator(form)
]


class Components(Model):
    schemas: dict[str, SchemaOrRef] = Field(default_factory=dict)
    parameters: dict[str, ParameterOrRef] = Field(default_factory=dict)


class MediaType(Model):
    body_schema: SchemaOrRef | None = Field(None, alias="schema")


class RequestBody(Model):
    content: dict[str, MediaType]

    def json_schema(self) -> SchemaOrRef | None:
        """Returns the schema of the body's JSON, or None when it takes no JSON."""
        media = self.content.get(JSON)
        return media.body_schema if media else None


class Operation(Model):
    name: Annotated[OperationName, AfterValidator(OperationName.from_operation_id)] = Field(alias="operationId")
    summary: Annotated[Summary, AfterValidator(Summary.of)] = Summary("")
    parameters: tuple[ParameterOrRef, ...] = ()
    request_body: RequestBody | None = Field(None, alias="requestBody")

    def multi_segment(self, components: Components) -> frozenset[str]:
        """Returns the names of the path parameters that take several segments."""
        params = (p.resolve(components) for p in self.parameters)
        return frozenset(p.name for p in params if p.takes_segments())

    def body_fields(self, components: Components) -> Iterator[Property]:
        """Yields the properties of the operation's JSON body, or none when it has no JSON body."""
        if self.request_body and (schema := self.request_body.json_schema()):
            yield from schema.resolve(components).body_fields(components)


class Method(StrEnum):
    """A key of a path item that names an operation."""

    GET = "get"
    PUT = "put"
    POST = "post"
    DELETE = "delete"
    OPTIONS = "options"
    HEAD = "head"
    PATCH = "patch"
    TRACE = "trace"

    @property
    def http(self) -> HTTPMethod:
        return HTTPMethod(self.upper())


class PathItem(RootModel[dict[Method, Operation]]):
    """A path's operations by method, without the item's other keys, such as its parameters."""

    model_config = Model.model_config

    @model_validator(mode="before")
    @classmethod
    def operations_only(cls, value: object) -> object:
        return {k: v for k, v in value.items() if k in Method} if isinstance(value, dict) else value


class Endpoint(NamedTuple):
    """An operation of the spec, with the method and the path that it serves."""

    method: HTTPMethod
    path: str
    operation: Operation


class Spec(Model):
    """An OpenAPI description."""

    paths: dict[str, PathItem]
    components: Components = Components()

    def endpoints(self) -> Iterator[Endpoint]:
        for path, item in self.paths.items():
            for method, operation in item.root.items():
                yield Endpoint(method.http, path, operation)
