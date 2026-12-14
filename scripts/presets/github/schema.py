"""GitHub's GraphQL schema, as the mutations that the GitHub preset declares and the lookups it checks."""

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Self

from graphql import (
    GraphQLField,
    GraphQLID,
    GraphQLInputField,
    GraphQLSchema,
    assert_input_object_type,
    build_client_schema,
    get_named_type,
    get_nullable_type,
    is_enum_type,
    is_non_null_type,
)

from ..actions import Description, TypeNames
from ..config import Lookup
from ..names import FieldName, FieldPath, LookupName, RootType
from .fields import shows
from .lookups import LookupCheck
from .mutations import SpecMutation, TargetField
from .request import GraphQLRoot

# The input field that GraphQL only echoes back in the payload, which no approval needs.
CLIENT_MUTATION_ID = FieldName("clientMutationId")


@dataclass(frozen=True)
class InputField:
    """A field of a mutation's input, by its name."""

    name: FieldName
    field: GraphQLInputField

    def lists_values(self) -> bool:
        """Checks whether the schema lists the values that the field may hold."""
        return is_enum_type(get_named_type(self.field.type))

    def required_id(self) -> bool:
        return is_non_null_type(self.field.type) and get_nullable_type(self.field.type) is GraphQLID


@dataclass(frozen=True)
class MutationInput:
    """A mutation's one argument and the fields of its input type."""

    arg: FieldName
    fields: tuple[InputField, ...]

    @classmethod
    def of(cls, field: GraphQLField) -> Self:
        """Errors when the mutation takes other than one input object."""
        ((arg, value),) = field.args.items()
        fields = assert_input_object_type(get_named_type(value.type)).fields
        return cls(FieldName(arg), tuple(InputField(FieldName(name), f) for name, f in fields.items()))

    def target(self) -> TargetField | None:
        """Returns the first required ID field, or None when there is none (ADR 0019)."""
        return next((TargetField.of(self.arg, f.name) for f in self.fields if f.required_id()), None)

    def shown(self) -> tuple[FieldPath, ...]:
        """Returns the input's fields that an approval may show."""
        return tuple(
            FieldPath.under(self.arg, f.name) for f in self.fields if f.name != CLIENT_MUTATION_ID and shows(f)
        )


@dataclass(frozen=True)
class GitHubSchema:
    """GitHub's GraphQL schema, as the mutations that the GitHub preset declares."""

    schema: GraphQLSchema

    @classmethod
    def parse(cls, introspection: bytes) -> Self:
        """Reads an introspection result, as octokit/graphql-schema publishes GitHub's."""
        return cls(build_client_schema(json.loads(introspection), assume_valid=True))

    def mutation_fields(self) -> dict[GraphQLRoot, GraphQLField]:
        """Errors when the schema has no mutation type."""
        if (root := self.schema.mutation_type) is None:
            raise SystemExit("the GraphQL schema has no mutation type")
        # mypy reads graphql-core's cached properties as Any.
        fields: dict[str, GraphQLField] = root.fields
        return {GraphQLRoot(RootType.MUTATION, name): f for name, f in fields.items()}

    def mutations(self) -> dict[GraphQLRoot, SpecMutation]:
        """Returns the mutations that --write declares, by their root field."""
        found: dict[GraphQLRoot, SpecMutation] = {}
        types = TypeNames(self.schema.type_map)
        for root, f in self.mutation_fields().items():
            if target := (given := MutationInput.of(f)).target():
                found[root] = SpecMutation(root, Description.of(f.description or "", types), given.shown(), target)
        return found

    def lookup_problems(self, lookups: Mapping[LookupName, Lookup]) -> Iterator[str]:
        return LookupCheck(self.schema, lookups).problems()
