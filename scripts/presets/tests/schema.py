"""A small GraphQL schema in GitHub's shape, for the checks of mutations and the node lookup."""

from graphql import build_schema

from ..github.mutations import GitHubSchema

# A few nodes, some with a url, and the node lookup's root field.
NODES = """
interface Node { id: ID! }
interface UniformResourceLocatable { url: String! }
type Issue implements Node & UniformResourceLocatable { id: ID! url: String! }
type Label implements Node { id: ID! url: String! }
type License implements Node { id: ID! url: String }
type Ref implements Node { id: ID! }
enum MigrationSourceType { GITHUB }
type Query { node(id: ID!): Node }
type Mutation
"""


def mutation(name: str, description: str, *fields: str) -> str:
    """Returns the SDL of the mutation and its input type, whose fields are SDL such as "issueId: ID!"."""
    return f"""
extend type Mutation {{ "{description}" {name}(input: {name}Input!): String }}
input {name}Input {{ clientMutationId: String {" ".join(fields)} }}
"""


def schema(*mutations: str) -> GitHubSchema:
    """Returns a schema of the mutations and the nodes. The mutation type may
    have no field, which a valid schema forbids."""
    return GitHubSchema(build_schema("".join((NODES, *mutations)), assume_valid=True))
