"""Checks what the GitHub check reads from a GraphQL schema: mutations, their targets, shown fields and actions."""

import re

from ..actions import Description
from ..config import GraphQLLookupRequest, Lookup, Preset
from ..github.mutations import NodeLookup, TargetField
from ..github.request import GraphQLRoot
from ..names import FieldPath, RootType
from .schema import ID, STRING, mutation, named, required, schema

LONG = "Updates the setting that says whether members of the enterprise can do it."
github = schema(
    mutation("addStar", "Adds a star to a Starrable.", ("starrableId", ID)),
    mutation(
        "closeIssue", "Closes an issue. It stays.", ("issueId", ID), ("reason", named("ENUM", "MigrationSourceType"))
    ),
    mutation("acceptTopicSuggestion", "Applies a suggested topic to the repository.", ("repositoryId", ID)),
    mutation(
        "createMigrationSource",
        "Creates an Octoshift migration source.",
        ("name", required(STRING)),
        ("accessToken", STRING),
        ("type", required(named("ENUM", "MigrationSourceType"))),
        ("ownerId", ID),
        ("githubPat", STRING),
    ),
    mutation("startOrganizationMigration", "Starts a migration.", ("sourceAccessToken", STRING), ("targetId", ID)),
    mutation("updateEnterpriseMembersCanDoItSettingForAllTheThings", LONG, ("enterpriseId", ID)),
    mutation("createUserList", "Creates a new user list.", ("name", STRING)),
)
found = {m.request.field: m for m in github.mutations().values()}

# The first ID names the target, through its own lookup or the node lookup.
assert found["addStar"].target == TargetField(FieldPath("input.starrableId"), NodeLookup.NODE)
assert found["addStar"].operation().target == '{{lookup "node" .input.starrableId}}'
assert found["closeIssue"].operation().target == '{{lookup "issue" .input.issueId}}'
assert found["acceptTopicSuggestion"].operation().target == '{{lookup "repository" .input.repositoryId}}'
assert github.untargeted() == {GraphQLRoot(RootType.MUTATION, "createUserList")}

# The action is the description's first sentence, or else the name in words.
assert found["addStar"].action() == "Add star to Starrable"
assert found["closeIssue"].action() == "Close issue"
assert found["acceptTopicSuggestion"].action() == "Apply suggested topic to repo"
assert found["updateEnterpriseMembersCanDoItSettingForAllTheThings"].action() is None
try:
    found["updateEnterpriseMembersCanDoItSettingForAllTheThings"].asking()
except SystemExit:
    pass
else:
    raise AssertionError("a mutation without a fitting action was declared")

# Its input's fields show, an enum's too, but clientMutationId and secrets in either spelling.
assert found["closeIssue"].shown == (FieldPath("input.issueId"), FieldPath("input.reason")), found["closeIssue"].shown
assert found["createMigrationSource"].shown == tuple(map(FieldPath, ["input.name", "input.type", "input.ownerId"])), (
    found["createMigrationSource"].shown
)
assert found["startOrganizationMigration"].shown == (FieldPath("input.targetId"),)


def node_lookup(query: str) -> Lookup:
    return Lookup(params=("id",), request=GraphQLLookupRequest(graphql=query), format="")


# The node lookup names every node with a url, and only types of the schema.
query = "query($id: ID!) { node(id: $id) { ... on UniformResourceLocatable { url } ... on Label { url } ... on Gone { url } } }"
assert list(github.unnamed_nodes(node_lookup(query))) == [
    "lookup node: no type Gone",
    "lookup node: selects no url of License",
], list(github.unnamed_nodes(node_lookup(query)))
assert list(github.unnamed_nodes(None)) == ["no lookup node"]

# No write of the GitHub preset shows a secret, whoever wrote it.
SECRET = re.compile(r"token|secret|password|pat", re.IGNORECASE)
for op in Preset.GITHUB.load().operations:
    for field in op.show or ():
        last = re.split(r"[._]|(?<=[a-z0-9])(?=[A-Z])", field)[-1]
        assert not SECRET.fullmatch(last), f"{op.name} shows {field}"

# A second verb joined by "or" loses its ending too.
assert Description("Creates or updates the identity provider for an enterprise.").summary().action() == (
    "Create or update identity provider"
)
