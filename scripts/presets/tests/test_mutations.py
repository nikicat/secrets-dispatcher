"""Checks what the GitHub check reads from a GraphQL schema: mutations, their targets, shown fields and actions."""

from ..actions import Action, Description, TypeNames
from ..config import Lookup, Preset
from ..github.fields import secret
from ..github.lookups import NodeLookup
from ..github.mutations import TargetField
from ..github.request import GraphQLRoot
from ..github.spec import GitHubSpec
from ..names import FieldPath, LookupName, RootType
from ..problem import Problem
from .schema import mutation, schema

LONG = "Updates the setting that says whether members of the enterprise can do it."
github = schema(
    mutation("addStar", "Adds a star to a Starrable.", "starrableId: ID!"),
    mutation("closeIssue", "Closes an issue. It stays.", "issueId: ID!", "reason: MigrationSourceType"),
    mutation("acceptTopicSuggestion", "Applies a suggested topic to the repository.", "repositoryId: ID!"),
    mutation(
        "createMigrationSource",
        "Creates an Octoshift migration source.",
        "name: String!",
        "accessToken: String",
        "type: MigrationSourceType!",
        "ownerId: ID!",
        "githubPat: String",
    ),
    mutation("startOrganizationMigration", "Starts a migration.", "sourceAccessToken: String", "targetId: ID!"),
    mutation("updateEnterpriseMembersCanDoItSettingForAllTheThings", LONG, "enterpriseId: ID!"),
    mutation("createUserList", "Creates a new user list.", "name: String"),
    mutation("changeUserStatus", "Updates your status.", "organizationId: ID", "message: String"),
    mutation("updateIssueIssueType", "Updates an issue's type.", "issueTypeId: ID", "issueId: ID!"),
)
found = {m.request.field: m for m in github.mutations().values()}

# The first required ID names the target, through its own lookup or the node lookup.
assert found["addStar"].target == TargetField(FieldPath("input.starrableId"), NodeLookup.NODE)
assert found["addStar"].operation().target == '{{lookup "node" .input.starrableId}}'
assert found["closeIssue"].operation().target == '{{lookup "issue" .input.issueId}}'
assert found["acceptTopicSuggestion"].operation().target == '{{lookup "repository" .input.repositoryId}}'
assert found["updateIssueIssueType"].operation().target == '{{lookup "issue" .input.issueId}}'
untargeted = GitHubSpec({}, github).untargeted
assert untargeted == {GraphQLRoot(RootType.MUTATION, n) for n in ["createUserList", "changeUserStatus"]}, untargeted

# The action is the description's first sentence, or else the name in words.
assert found["addStar"].action() == "Add star"
assert found["closeIssue"].action() == "Close issue"
assert found["acceptTopicSuggestion"].action() == "Apply suggested topic to repo"
assert not found["updateEnterpriseMembersCanDoItSettingForAllTheThings"].action().fits()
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


def lookup(query: str) -> Lookup:
    return Lookup.model_validate({"params": ["id"], "request": {"graphql": query}, "format": ""})


def unnamed(query: str) -> list[Problem]:
    """Returns what the check reports of the node lookups, whose node lookup has the query."""
    named = lookup("query($id: ID!) { node(id: $id) { id } }")
    lookups = {LookupName(n): named for n in NodeLookup} | {LookupName(NodeLookup.NODE): lookup(query)}
    return list(github.lookup_problems(lookups))


# The node lookup names every node with a url, through an interface or by name.
assert unnamed(
    "query($id: ID!) { node(id: $id) { ... on UniformResourceLocatable { url } ... on Label { url } } }"
) == [Problem("lookup node", "selects no url of License")]
# The preset has every lookup that a generated target names.
assert list(github.lookup_problems({})) == [Problem(f"lookup {n}", "not declared") for n in NodeLookup]
# Its query follows the schema: it names only the schema's types, and no two of its fields differ in type.
problems = unnamed(
    "query($id: ID!) { node(id: $id) { ... on Gone { url } ... on Issue { url } ... on License { url } } }"
)
assert problems == [
    Problem(
        "lookup node",
        "Fields 'url' conflict because they return conflicting types 'String!' and 'String'."
        " Use different aliases on the fields to fetch both if this was intentional.",
    ),
    Problem("lookup node", "Unknown type 'Gone'. Did you mean 'Node'?"),
    Problem("lookup node", "selects no url of Label"),
], problems


# No write of the GitHub preset shows a secret, whoever wrote it.
for op in Preset.GITHUB.load().operations:
    for field in op.show:
        assert not secret(field.leaf()), f"{op.name} shows {field}"

# A second verb joined by "or" loses its ending too.
assert Description("Creates or updates the identity provider for an enterprise.").summary().action() == (
    "Create or update identity provider"
)

# A type name reads as words, and words that name no object are left out.
TYPES = TypeNames(["Issue", "IssueComment", "ProjectColumn", "PullRequest", "Ref"])
for description, action in {
    "Adds a card to a ProjectColumn.": "Add card to project column",
    "Deletes an IssueComment object.": "Delete issue comment",
    "Adds a comment to an Issue or Pull Request.": "Add comment to issue or PR",
    "Create a new Git Ref.": "Create Git ref",
    "Updates an existing label.": "Update label",
    "Adds a sub-issue to a given issue.": "Add sub-issue to issue",
    "Adds assignees to an assignable object.": "Add assignees",
    "Removes a reaction from a subject.": "Remove reaction",
}.items():
    assert Description.of(description, TYPES).summary().action() == action, description

# An action that stops before its object does not fit.
assert not Action.of_name("addRelatesTo").fits()
assert not Action("Lock").fits()
assert not Action("").fits()
