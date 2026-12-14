from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import ReprEnum
from operator import attrgetter

from graphql import (
    DocumentNode,
    GraphQLObjectType,
    GraphQLSchema,
    InlineFragmentNode,
    Visitor,
    assert_interface_type,
    is_type_sub_type_of,
    validate,
    visit,
)

from ..config import Lookup
from ..names import FieldName, LookupName
from ..problem import Problem

# The interface of every object that the node lookup may name.
NODE_INTERFACE = "Node"
# The field by which the node lookup names an object.
URL_FIELD = "url"


class NodeLookup(LookupName, ReprEnum):
    """A lookup of the GitHub preset that names a node by its id (ADR 0021)."""

    REPOSITORY = "repository"
    ISSUE = "issue"
    COMMENT = "comment"
    NODE = "node"


# docs/presets/github.yaml says which nodes each lookup names. NODE takes any
# other ID, subjectId too, since it may be a release or a commit.
ID_LOOKUPS: dict[FieldName, NodeLookup] = {
    FieldName("repositoryId"): NodeLookup.REPOSITORY,
    **dict.fromkeys(
        map(
            FieldName,
            ["issueId", "pullRequestId", "discussionId", "duplicateId", "labelableId", "assignableId", "lockableId"],
        ),
        NodeLookup.ISSUE,
    ),
    **dict.fromkeys(map(FieldName, ["issueCommentId", "threadId", "commentId"]), NodeLookup.COMMENT),
}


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
class LookupCheck:
    """The GitHub preset's lookups, against GitHub's GraphQL schema."""

    schema: GraphQLSchema
    lookups: Mapping[LookupName, Lookup]

    def problems(self) -> Iterator[Problem]:
        yield from self.broken()
        yield from self.undeclared()
        yield from self.unnamed_nodes()

    def broken(self) -> Iterator[Problem]:
        """Yields where each lookup's query breaks the schema, which GitHub refuses."""
        for name, lookup in self.lookups.items():
            yield from (Problem.of_lookup(name, e.message) for e in validate(self.schema, lookup.request.document()))

    def undeclared(self) -> Iterator[Problem]:
        """Yields each node lookup that the preset lacks."""
        for n in NodeLookup:
            if n not in self.lookups:
                yield Problem.of_lookup(n, "not declared")

    def unnamed_nodes(self) -> Iterator[Problem]:
        """Yields each node with a url that the node lookup's fragments do not
        select, through an interface or by name."""
        if (lookup := self.lookups.get(NodeLookup.NODE)) is None:
            return
        names = FragmentTypes.of(lookup.request.document())
        fragments = [t for name in names if (t := self.schema.get_type(name))]
        for node in self.url_nodes():
            if not any(is_type_sub_type_of(self.schema, node, f) for f in fragments):
                yield Problem.of_lookup(NodeLookup.NODE, f"selects no url of {node.name}")

    def url_nodes(self) -> list[GraphQLObjectType]:
        """Returns the object types that are nodes and have a url, by name.

        Errors when the schema has no Node interface."""
        node = assert_interface_type(self.schema.get_type(NODE_INTERFACE))
        found = (t for t in self.schema.get_possible_types(node) if URL_FIELD in t.fields)
        return sorted(found, key=attrgetter("name"))
