import unittest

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


def lookup(query: str) -> Lookup:
    return Lookup.model_validate({"params": ["id"], "request": {"graphql": query}, "format": ""})


def unnamed(query: str) -> list[Problem]:
    """Returns the lookup problems when the node lookup has the given query and the others are declared."""
    named = lookup("query($id: ID!) { node(id: $id) { id } }")
    lookups: dict[LookupName, Lookup] = {n: named for n in NodeLookup}
    lookups[NodeLookup.NODE] = lookup(query)
    return list(github.lookup_problems(lookups))


TYPES = TypeNames(["Issue", "IssueComment", "ProjectColumn", "PullRequest", "Ref"])


class MutationTest(unittest.TestCase):
    def test_target(self) -> None:
        """The first required ID names the target, through its own lookup or the node lookup."""
        self.assertEqual(found["addStar"].target, TargetField(FieldPath("input.starrableId"), NodeLookup.NODE))
        self.assertEqual(found["addStar"].operation().target, '{{lookup "node" .input.starrableId}}')
        self.assertEqual(found["closeIssue"].operation().target, '{{lookup "issue" .input.issueId}}')
        self.assertEqual(
            found["acceptTopicSuggestion"].operation().target, '{{lookup "repository" .input.repositoryId}}'
        )
        self.assertEqual(found["updateIssueIssueType"].operation().target, '{{lookup "issue" .input.issueId}}')
        untargeted = GitHubSpec({}, github).untargeted
        self.assertEqual(
            untargeted, {GraphQLRoot(RootType.MUTATION, n) for n in ["createUserList", "changeUserStatus"]}
        )

    def test_action(self) -> None:
        """The action is the description's first sentence, or else the name in words."""
        self.assertEqual(found["addStar"].action(), "Add star")
        self.assertEqual(found["closeIssue"].action(), "Close issue")
        self.assertEqual(found["acceptTopicSuggestion"].action(), "Apply suggested topic to repo")
        self.assertFalse(found["updateEnterpriseMembersCanDoItSettingForAllTheThings"].action().fits())
        with self.assertRaises(SystemExit):
            found["updateEnterpriseMembersCanDoItSettingForAllTheThings"].asking()

    def test_shown(self) -> None:
        """A mutation shows the fields of its input, enum fields included. It hides clientMutationId,
        and secret fields whether their names are in snake_case or camelCase."""
        self.assertEqual(found["closeIssue"].shown, (FieldPath("input.issueId"), FieldPath("input.reason")))
        self.assertEqual(
            found["createMigrationSource"].shown, tuple(map(FieldPath, ["input.name", "input.type", "input.ownerId"]))
        )
        self.assertEqual(found["startOrganizationMigration"].shown, (FieldPath("input.targetId"),))

    def test_node_lookup_names_every_url(self) -> None:
        """The node lookup names every node with a url, through an interface or by name."""
        self.assertEqual(
            unnamed(
                "query($id: ID!) { node(id: $id) { ... on UniformResourceLocatable { url } ... on Label { url } } }"
            ),
            [Problem.of_lookup(NodeLookup.NODE, "selects no url of License")],
        )

    def test_lookups_declared(self) -> None:
        """The preset has every lookup that a generated target names."""
        self.assertEqual(list(github.lookup_problems({})), [Problem.of_lookup(n, "not declared") for n in NodeLookup])

    def test_lookup_follows_schema(self) -> None:
        """The node lookup's query names only the schema's types, and no two of its fields differ in type."""
        problems = unnamed(
            "query($id: ID!) { node(id: $id) { ... on Gone { url } ... on Issue { url } ... on License { url } } }"
        )
        self.assertEqual(
            problems,
            [
                Problem.of_lookup(
                    NodeLookup.NODE,
                    "Fields 'url' conflict because they return conflicting types 'String!' and 'String'."
                    " Use different aliases on the fields to fetch both if this was intentional.",
                ),
                Problem.of_lookup(NodeLookup.NODE, "Unknown type 'Gone'. Did you mean 'Node'?"),
                Problem.of_lookup(NodeLookup.NODE, "selects no url of Label"),
            ],
        )

    def test_preset_shows_no_secret(self) -> None:
        """No write of the GitHub preset shows a secret, whoever wrote it."""
        for op in Preset.GITHUB.load().operations:
            for field in op.show:
                self.assertFalse(secret(field.leaf()), f"{op.name} shows {field}")

    def test_second_verb(self) -> None:
        """A second verb joined by "or" loses its ending too."""
        self.assertEqual(
            Description("Creates or updates the identity provider for an enterprise.").summary().action(),
            "Create or update identity provider",
        )

    def test_type_names(self) -> None:
        """A type name reads as words, and words that name no object are left out."""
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
            with self.subTest(description=description):
                self.assertEqual(Description.of(description, TYPES).summary().action(), action)

    def test_action_without_object(self) -> None:
        """An action that stops before its object does not fit."""
        self.assertFalse(Action.of_name("addRelatesTo").fits())
        self.assertFalse(Action("Lock").fits())
        self.assertFalse(Action("").fits())
