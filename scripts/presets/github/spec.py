from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from http import HTTPMethod
from typing import TYPE_CHECKING, Self

from ..actions import Summary
from ..config import Operation
from ..fetch import Fetcher
from ..names import FieldPath, OperationName
from ..openapi import Components, Endpoint, Spec
from ..paths import TemplatePath
from ..problem import Problem
from .fields import shows
from .mutations import SpecMutation
from .request import GraphQLRoot, RequestKey, RestRequest, SpecKey
from .schema import GitHubSchema

if TYPE_CHECKING:
    from .preset import PresetEntry

GITHUB_REST = (
    "https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json"
)
GITHUB_GRAPHQL = "https://raw.githubusercontent.com/octokit/graphql-schema/main/schema.json"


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
            op.name,
            op.summary,
            tuple(dict.fromkeys(f.path() for f in op.body_fields(components) if shows(f))),
        )

    def operation(self) -> Operation:
        """Returns the operation as a preset declares an operation that runs unasked."""
        return Operation(name=self.name, request=self.request.config())

    def asking(self) -> Operation:
        """Returns the operation as a preset declares a write, whose approval names its action and shows its body."""
        return self.operation().asking(self.summary.action().fitting(self.name), self.shown)

    def reads(self) -> bool:
        return self.request.method is HTTPMethod.GET

    def takes(self, e: PresetEntry) -> bool:
        """Checks whether it matches every request of the entry."""
        return e.rest is not None and self.request.takes(e.rest)

    def taken_by(self, e: PresetEntry) -> bool:
        """Checks whether the entry matches every request of it."""
        return e.rest is not None and e.rest.takes(self.request)

    def respecified(self, e: PresetEntry) -> PresetEntry | None:
        """Returns the entry with the spec's show list, or None when it already
        shows that list or is not on one line."""
        return e.showing(self.shown)

    def show_problem(self, e: PresetEntry) -> Problem | None:
        """Reports an entry that shows none of its body's fields."""
        if not e.op.show and self.shown:
            return Problem(e.op.name, f"shows no field of its body, the spec has {', '.join(self.shown)}")
        return None


# An operation of GitHub's specs that the preset can declare.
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
        schema = GitHubSchema.parse(fetcher.body(GITHUB_GRAPHQL))
        return cls({o.request.key(): o for o in ops}, schema)

    @cached_property
    def mutations(self) -> dict[GraphQLRoot, SpecMutation]:
        return self.schema.mutations()

    @cached_property
    def mutation_roots(self) -> frozenset[GraphQLRoot]:
        return frozenset(self.schema.mutation_fields())

    @cached_property
    def untargeted(self) -> frozenset[GraphQLRoot]:
        """Returns the mutations without a required ID field, which are declared by hand (ADR 0019)."""
        return self.mutation_roots.difference(self.mutations)

    @cached_property
    def declarable(self) -> dict[SpecKey, Declarable]:
        """Returns the operations that the preset can declare, by their key."""
        ops: list[tuple[SpecKey, Declarable]] = [*self.rest.items(), *self.mutations.items()]
        return dict(ops)

    def has_mutation(self, root: GraphQLRoot) -> bool:
        return root in self.mutation_roots

    def found(self, key: SpecKey | None) -> Declarable | None:
        """Returns the spec's operation for the key."""
        return self.declarable.get(key) if key else None

    def missing(self, declared: set[SpecKey]) -> list[Declarable]:
        """Returns the spec's operations that are not declared."""
        return [o for key, o in self.declarable.items() if key not in declared]

    def lacking(self, declared: set[SpecKey]) -> Iterator[Problem]:
        """Yields each operation and untargeted mutation that is not declared."""
        for found in self.missing(declared):
            yield Problem(found.name, f"not declared, the spec has {found.request}")
        for root in sorted(self.untargeted - declared):
            yield Problem(
                root.name(), f"not declared, the spec has {root}, whose input has no required ID; declare it by hand"
            )
