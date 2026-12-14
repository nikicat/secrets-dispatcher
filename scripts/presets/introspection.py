"""Models of the parts of a GraphQL introspection result that the GitHub check reads."""

from __future__ import annotations

from enum import StrEnum
from functools import cached_property

from pydantic import BaseModel, ConfigDict, Field


class Model(BaseModel):
    model_config = ConfigDict(frozen=True)


class TypeKind(StrEnum):
    SCALAR = "SCALAR"
    OBJECT = "OBJECT"
    INTERFACE = "INTERFACE"
    UNION = "UNION"
    ENUM = "ENUM"
    INPUT_OBJECT = "INPUT_OBJECT"
    LIST = "LIST"
    NON_NULL = "NON_NULL"


# The scalar of a node's id.
ID_SCALAR = "ID"


class NamedRef(Model):
    name: str


class TypeRef(Model):
    """A field's type, which a list or a non-null wraps around a named type."""

    name: str | None = None
    kind: TypeKind | None = None
    of_type: TypeRef | None = Field(None, alias="ofType")

    def unwrapped(self, *wrappers: TypeKind) -> TypeRef:
        """Returns the type inside the given wrappers, such as ID for ID!."""
        t = self
        while t.kind in wrappers and t.of_type:
            t = t.of_type
        return t

    def named(self) -> str:
        """Returns the name of the type inside every wrapper."""
        return self.unwrapped(TypeKind.NON_NULL, TypeKind.LIST).name or ""

    def is_id(self) -> bool:
        """Checks whether the type is ID or ID!, not a list of them."""
        scalar = self.unwrapped(TypeKind.NON_NULL)
        return scalar.kind is TypeKind.SCALAR and scalar.name == ID_SCALAR


class InputValue(Model):
    """An argument of a field, or a field of an input type."""

    name: str
    type: TypeRef


class GraphQLField(Model):
    name: str
    description: str | None = None
    args: tuple[InputValue, ...] = ()
    type: TypeRef | None = None


class GraphQLType(Model):
    name: str
    kind: TypeKind | None = None
    # None for a type without fields, such as a scalar.
    fields: tuple[GraphQLField, ...] | None = None
    input_fields: tuple[InputValue, ...] | None = Field(None, alias="inputFields")
    interfaces: tuple[TypeRef, ...] | None = None
    # The object types that an interface or a union stands for.
    possible_types: tuple[TypeRef, ...] | None = Field(None, alias="possibleTypes")

    def field(self, name: str) -> GraphQLField | None:
        return next((f for f in self.fields or () if f.name == name), None)

    def implements(self, interface: str) -> bool:
        return any(i.name == interface for i in self.interfaces or ())

    def selected_by_fragment(self) -> frozenset[str]:
        """Returns the object types that a fragment on this type selects."""
        return frozenset({self.name, *(t.name or "" for t in self.possible_types or ())})


class Schema(Model):
    mutation_type: NamedRef = Field(alias="mutationType")
    types: tuple[GraphQLType, ...]

    @cached_property
    def by_name(self) -> dict[str, GraphQLType]:
        return {t.name: t for t in self.types}

    def mutation_root(self) -> GraphQLType | None:
        """Returns the type that the schema names its mutation type, or None when it has no such type."""
        return self.by_name.get(self.mutation_type.name)


class Introspection(Model):
    """The result of an introspection query, as octokit/graphql-schema publishes GitHub's."""

    graphql_schema: Schema = Field(alias="__schema")
