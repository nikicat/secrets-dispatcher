"""Models of the parts of a GraphQL introspection result that the GitHub check reads."""

from pydantic import BaseModel, ConfigDict, Field


class Model(BaseModel):
    model_config = ConfigDict(frozen=True)


class TypeRef(Model):
    name: str


class GraphQLField(Model):
    name: str


class GraphQLType(Model):
    name: str
    # None for a type without fields, such as a scalar.
    fields: tuple[GraphQLField, ...] | None = None

    def field_names(self) -> frozenset[str]:
        return frozenset(f.name for f in self.fields or ())


class Schema(Model):
    mutation_type: TypeRef = Field(alias="mutationType")
    types: tuple[GraphQLType, ...]

    def mutation_root(self) -> GraphQLType | None:
        """Returns the type that the schema names its mutation type, or None when it has no such type."""
        return next((t for t in self.types if t.name == self.mutation_type.name), None)


class Introspection(Model):
    """The result of an introspection query, as octokit/graphql-schema publishes GitHub's."""

    graphql_schema: Schema = Field(alias="__schema")
