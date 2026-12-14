"""GitHub's REST spec and GraphQL schema, as the operations and mutations that the GitHub preset follows."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from http import HTTPMethod
from typing import TYPE_CHECKING, Self

from ..actions import MAX_ACTION, Action, Summary
from ..config import Operation
from ..fetch import Fetcher
from ..introspection import Introspection
from ..names import FieldName, FieldPath, OperationName
from ..openapi import Components, Endpoint, Spec
from ..paths import TemplatePath
from .fields import shows
from .mutations import GITHUB_GRAPHQL, GitHubSchema, SpecMutation
from .request import GraphQLRoot, RequestKey, RestRequest, SpecKey

if TYPE_CHECKING:
    from .preset import PresetEntry

GITHUB_REST = (
    "https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json"
)


@dataclass(frozen=True)
class SpecOperation:
    """An operation of GitHub's REST spec, as the preset declares it."""

    request: RestRequest
    name: OperationName
    summary: Summary
    # The top-level fields of its JSON body that an approval may show.
    shown: tuple[FieldPath, ...]

    @classmethod
    def of(cls, endpoint: Endpoint, components: Components) -> Self:
        op = endpoint.operation
        path = TemplatePath.from_spec(endpoint.path, op.multi_segment(components))
        return cls(
            RestRequest(endpoint.method, path),
            OperationName.from_operation_id(op.operation_id),
            Summary.of(op.summary),
            tuple(
                dict.fromkeys(f.name for f in op.body_fields(components) if shows(FieldName(f.name), f.lists_values()))
            ),
        )

    def action(self) -> Action:
        """Errors when the action is longer than MAX_ACTION characters."""
        action = self.summary.action()
        if not action.fits():
            raise SystemExit(
                f"{self.name}: the action {action!r} is longer than {MAX_ACTION} characters;"
                " declare the operation by hand with a shorter action"
            )
        return action

    def operation(self) -> Operation:
        """Returns the operation as a preset declares an operation that runs unasked."""
        return Operation(name=self.name, request=self.request.config())

    def asking(self) -> Operation:
        """Returns the operation as a preset declares a write, whose approval names its action and shows its body."""
        return Operation(name=self.name, request=self.request.config(), action=self.action(), show=self.shown or None)

    def reads(self) -> bool:
        return self.request.method is HTTPMethod.GET

    def takes(self, e: PresetEntry) -> bool:
        """Checks whether it matches every request of the entry."""
        return e.rest is not None and self.request.takes(e.rest)

    def taken_by(self, e: PresetEntry) -> bool:
        """Checks whether the entry matches every request of it."""
        return e.rest is not None and e.rest.takes(self.request)

    def respecified(self, e: PresetEntry) -> PresetEntry | None:
        """Sets the show list of any one-line entry."""
        return e.showing(self.shown)

    def show_problem(self, e: PresetEntry) -> str | None:
        """Reports an entry that shows none of its body's fields."""
        if e.op.show is None and self.shown:
            return f"{e.op.name}: shows no field of its body, the spec has {', '.join(self.shown)}"
        return None


# An operation of GitHub's specs that --write can add to the preset.
type Declarable = SpecOperation | SpecMutation


@dataclass(frozen=True)
class GitHubSpec:
    """GitHub's REST spec and GraphQL schema, which the GitHub preset follows."""

    rest: dict[RequestKey, SpecOperation]
    schema: GitHubSchema

    @classmethod
    def fetch(cls, fetcher: Fetcher) -> Self:
        rest = fetcher.document(GITHUB_REST, Spec)
        ops = (SpecOperation.of(e, rest.components) for e in rest.endpoints())
        schema = GitHubSchema(fetcher.document(GITHUB_GRAPHQL, Introspection).graphql_schema)
        return cls({o.request.key(): o for o in ops}, schema)

    @cached_property
    def mutations(self) -> dict[GraphQLRoot, SpecMutation]:
        return self.schema.mutations()

    @cached_property
    def untargeted(self) -> frozenset[GraphQLRoot]:
        """Returns the mutations whose input has no ID, which --write leaves to be declared by hand."""
        return self.schema.untargeted()

    @cached_property
    def declarable(self) -> dict[SpecKey, Declarable]:
        """Returns the operations that --write can add, by their key."""
        ops: list[tuple[SpecKey, Declarable]] = [*self.rest.items(), *self.mutations.items()]
        return dict(ops)

    def has_mutation(self, root: GraphQLRoot) -> bool:
        return root in self.mutations or root in self.untargeted

    def found(self, key: SpecKey | None) -> Declarable | None:
        """Returns the spec's operation for the key."""
        return self.declarable.get(key) if key else None

    def missing(self, declared: set[SpecKey]) -> list[Declarable]:
        """Returns the spec's operations that are not declared, but those left to be declared by hand."""
        return [o for key, o in self.declarable.items() if key not in declared]

    def lacking(self, declared: set[SpecKey]) -> Iterator[str]:
        """Yields each operation that is not declared, then each mutation without an ID input."""
        for found in self.missing(declared):
            yield f"{found.name}: not declared, the spec has {found.request}"
        for root in sorted(self.untargeted - declared):
            yield f"{root.name()}: not declared, the spec has {root}, whose input has no ID; declare it by hand"
