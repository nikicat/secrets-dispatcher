"""A small GraphQL schema in GitHub's shape, for the checks of mutations and the node lookup."""

from ..github.mutations import GitHubSchema
from ..introspection import Schema

type Json = dict[str, object]


def named(kind: str, name: str) -> Json:
    return {"kind": kind, "name": name}


def required(t: Json) -> Json:
    return {"kind": "NON_NULL", "ofType": t}


ID = required(named("SCALAR", "ID"))
STRING = named("SCALAR", "String")


def mutation(name: str, description: str, *fields: tuple[str, Json]) -> tuple[Json, Json]:
    """Returns the mutation's field and its input type."""
    input_type = f"{name}Input"
    field: Json = {
        "name": name,
        "description": description,
        "args": [{"name": "input", "type": required(named("INPUT_OBJECT", input_type))}],
    }
    return field, {
        "kind": "INPUT_OBJECT",
        "name": input_type,
        "inputFields": [{"name": "clientMutationId", "type": STRING}, *({"name": n, "type": t} for n, t in fields)],
    }


def node(name: str, *fields: str, interfaces: tuple[str, ...] = ()) -> Json:
    return {
        "kind": "OBJECT",
        "name": name,
        "fields": [{"name": f} for f in ("id", *fields)],
        "interfaces": [named("INTERFACE", i) for i in ("Node", *interfaces)],
    }


def schema(*mutations: tuple[Json, Json]) -> GitHubSchema:
    """Returns a schema of the mutations, with a few nodes, some with a url."""
    return GitHubSchema(
        Schema.model_validate(
            {
                "mutationType": {"name": "Mutation"},
                "types": [
                    {"kind": "OBJECT", "name": "Mutation", "fields": [field for field, _ in mutations]},
                    *(input_type for _, input_type in mutations),
                    {"kind": "SCALAR", "name": "ID"},
                    {"kind": "SCALAR", "name": "String"},
                    {"kind": "ENUM", "name": "MigrationSourceType"},
                    {"kind": "INTERFACE", "name": "Node", "fields": [{"name": "id"}]},
                    {
                        "kind": "INTERFACE",
                        "name": "UniformResourceLocatable",
                        "fields": [{"name": "url"}],
                        "possibleTypes": [named("OBJECT", "Issue")],
                    },
                    node("Issue", "url", interfaces=("UniformResourceLocatable",)),
                    node("Label", "url"),
                    node("License", "url"),
                    node("Ref"),
                ],
            }
        )
    )
