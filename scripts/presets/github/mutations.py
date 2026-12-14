"""GitHub's GraphQL mutations, as the GitHub preset declares them, and the node lookup that names what they act on."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from operator import attrgetter
from typing import TYPE_CHECKING, Self

from graphql import (
    DocumentNode,
    GraphQLField,
    GraphQLID,
    GraphQLInputField,
    GraphQLObjectType,
    GraphQLSchema,
    InlineFragmentNode,
    Visitor,
    assert_input_object_type,
    assert_interface_type,
    build_client_schema,
    get_named_type,
    get_nullable_type,
    is_enum_type,
    is_type_sub_type_of,
    validate,
    visit,
)

from ..actions import MAX_ACTION, Action, Description
from ..config import Lookup, Operation
from ..editing import FlowLine
from ..names import FieldName, FieldPath, LookupName, OperationName, RootType, Template
from .fields import shows
from .request import GraphQLRoot

if TYPE_CHECKING:
    from .preset import PresetEntry

GITHUB_GRAPHQL = "https://raw.githubusercontent.com/octokit/graphql-schema/main/schema.json"
# The input field that GraphQL only echoes back in the payload, which no approval needs.
CLIENT_MUTATION_ID = FieldName("clientMutationId")
# The interface of every object that the node lookup may name, and the field that it names it by.
NODE_INTERFACE = "Node"
URL_FIELD = "url"


class NodeLookup(StrEnum):
    """A lookup of the GitHub preset that names a node by its id (ADR 0021)."""

    REPOSITORY = "repository"
    ISSUE = "issue"
    COMMENT = "comment"
    # Any node, by its url, or else by its type and id.
    NODE = "node"


# The lookup that names the node of a mutation's first ID, by the ID's name.
# NODE names any other, subjectId too, since it may be a release or a commit.
ID_LOOKUPS: dict[FieldName, NodeLookup] = {
    FieldName("repositoryId"): NodeLookup.REPOSITORY,
    # An Issue, a PullRequest or a Discussion, or what only they are.
    **dict.fromkeys(
        map(
            FieldName,
            ["issueId", "pullRequestId", "discussionId", "duplicateId", "labelableId", "assignableId", "lockableId"],
        ),
        NodeLookup.ISSUE,
    ),
    # An IssueComment, a PullRequestReviewThread or a DiscussionComment.
    **dict.fromkeys(map(FieldName, ["issueCommentId", "threadId", "commentId"]), NodeLookup.COMMENT),
}


@dataclass(frozen=True)
class TargetField:
    """The input field whose node a mutation acts on, and the lookup that names it."""

    path: FieldPath
    lookup: NodeLookup

    @classmethod
    def of(cls, arg: str, field: FieldName) -> Self:
        return cls(FieldPath(f"{arg}.{field}"), ID_LOOKUPS.get(field, NodeLookup.NODE))

    def template(self) -> Template:
        return Template(f'{{{{lookup "{self.lookup}" .{self.path}}}}}')


@dataclass(frozen=True)
class InputField:
    """A field of a mutation's input, by its name."""

    name: FieldName
    field: GraphQLInputField

    def lists_values(self) -> bool:
        """Checks whether the schema lists the values that the field may hold."""
        return is_enum_type(get_named_type(self.field.type))


@dataclass(frozen=True)
class SpecMutation:
    """A mutation of GitHub's GraphQL schema whose input names a node by its ID."""

    request: GraphQLRoot
    name: OperationName
    description: Description
    # The top-level fields of its input that an approval may show.
    shown: tuple[FieldPath, ...]
    target: TargetField

    def action(self) -> Action | None:
        """Returns the description's first sentence shortened, or else the
        name in words, or None when neither fits."""
        candidates = (self.description.summary().action(), Action.of_name(self.request.field))
        return next((a for a in candidates if a.fits()), None)

    def operation(self) -> Operation:
        """Returns the mutation as a preset declares one that runs unasked."""
        return Operation(name=self.name, request=self.request.config(), target=self.target.template())

    def asking(self) -> Operation:
        """Returns the mutation as a preset declares a write.

        Errors when no action fits."""
        if (action := self.action()) is None:
            raise SystemExit(
                f"{self.name}: neither the description nor the name fits an action of {MAX_ACTION} characters;"
                " declare the mutation by hand"
            )
        return self.operation().asking(action, self.shown)

    def reads(self) -> bool:
        return False

    def takes(self, e: PresetEntry) -> bool:
        """A mutation takes no other operation's requests, so it goes last."""
        return False

    def taken_by(self, e: PresetEntry) -> bool:
        return False

    def generated(self, e: PresetEntry) -> bool:
        """Checks whether --write wrote the entry: its line, show list aside, is
        the one --write writes. Other entries were written by hand."""
        if self.action() is None:
            return False
        return e.lines[e.item] == FlowLine.of(self.asking()).showing(e.op.show).render()

    def respecified(self, e: PresetEntry) -> PresetEntry | None:
        """Sets the show list of a generated entry only."""
        return e.showing(self.shown) if self.generated(e) else None

    def show_problem(self, e: PresetEntry) -> str | None:
        """Reports a generated entry whose show list differs from the schema's."""
        if self.generated(e) and e.op.show != self.shown:
            return f"{e.op.name}: shows [{', '.join(e.op.show)}], the schema has [{', '.join(self.shown)}]"
        return None


class FragmentTypes(Visitor):
    """Collects the types that a document's inline fragments name, such as Issue for "... on Issue"."""

    def __init__(self) -> None:
        super().__init__()
        self.names: list[str] = []

    def enter_inline_fragment(self, node: InlineFragmentNode, *_: object) -> None:
        if node.type_condition:
            self.names.append(node.type_condition.name.value)

    @classmethod
    def of(cls, document: DocumentNode) -> list[str]:
        found = cls()
        visit(document, found)
        return found.names


@dataclass(frozen=True)
class GitHubSchema:
    """GitHub's GraphQL schema, as the mutations that the GitHub preset declares."""

    schema: GraphQLSchema

    @classmethod
    def parse(cls, introspection: bytes) -> Self:
        """Reads an introspection result, as octokit/graphql-schema publishes GitHub's."""
        return cls(build_client_schema(json.loads(introspection), assume_valid=True))

    def mutation_fields(self) -> dict[str, GraphQLField]:
        """Errors when the schema has no mutation type."""
        if (root := self.schema.mutation_type) is None:
            raise SystemExit(f"{GITHUB_GRAPHQL} has no mutation type")
        # mypy reads graphql-core's cached properties as Any.
        fields: dict[str, GraphQLField] = root.fields
        return fields

    def input(self, field: GraphQLField) -> tuple[str, dict[str, GraphQLInputField]]:
        """Returns the name of the mutation's one argument and the fields of its input type.

        Errors when the mutation takes other than one input object."""
        ((arg, value),) = field.args.items()
        return arg, assert_input_object_type(get_named_type(value.type)).fields

    def target(self, field: GraphQLField) -> TargetField | None:
        """Returns the first ID field of the mutation's input, or None when it has none."""
        arg, inputs = self.input(field)
        ids = (name for name, f in inputs.items() if get_nullable_type(f.type) is GraphQLID)
        return next((TargetField.of(arg, FieldName(name)) for name in ids), None)

    def shown(self, field: GraphQLField) -> tuple[FieldPath, ...]:
        """Returns the input's fields that an approval may show, but clientMutationId."""
        arg, inputs = self.input(field)
        fields = (InputField(FieldName(name), f) for name, f in inputs.items())
        return tuple(FieldPath(f"{arg}.{f.name}") for f in fields if f.name != CLIENT_MUTATION_ID and shows(f))

    def mutations(self) -> dict[GraphQLRoot, SpecMutation]:
        """Returns the mutations whose input has an ID, by their root field."""
        found: dict[GraphQLRoot, SpecMutation] = {}
        for name, f in self.mutation_fields().items():
            if target := self.target(f):
                root = GraphQLRoot(RootType.MUTATION, name)
                found[root] = SpecMutation(root, root.name(), Description(f.description or ""), self.shown(f), target)
        return found

    def untargeted(self) -> frozenset[GraphQLRoot]:
        """Returns the mutations whose input has no ID, which are declared by hand."""
        return frozenset(
            GraphQLRoot(RootType.MUTATION, name) for name, f in self.mutation_fields().items() if not self.target(f)
        )

    def url_nodes(self) -> list[GraphQLObjectType]:
        """Returns the object types that are nodes and have a url, by name.

        Errors when the schema has no Node interface."""
        node = assert_interface_type(self.schema.get_type(NODE_INTERFACE))
        found = (t for t in self.schema.get_possible_types(node) if URL_FIELD in t.fields)
        return sorted(found, key=attrgetter("name"))

    def broken_lookups(self, lookups: dict[LookupName, Lookup]) -> Iterator[str]:
        """Yields where each lookup's query breaks the schema, which GitHub refuses."""
        for name, lookup in lookups.items():
            yield from (f"lookup {name}: {e.message}" for e in validate(self.schema, lookup.request.document()))

    def unnamed_nodes(self, lookup: Lookup | None) -> Iterator[str]:
        """Yields each node with a url that the node lookup's fragments do not
        select, through an interface or by name."""
        if lookup is None:
            yield f"no lookup {NodeLookup.NODE}"
            return
        document = lookup.request.document()
        fragments = [t for name in FragmentTypes.of(document) if (t := self.schema.get_type(name))]
        for node in self.url_nodes():
            if not any(is_type_sub_type_of(self.schema, node, f) for f in fragments):
                yield f"lookup {NodeLookup.NODE}: selects no url of {node.name}"


def node_lookup(lookups: dict[LookupName, Lookup]) -> Lookup | None:
    return lookups.get(LookupName(NodeLookup.NODE))
