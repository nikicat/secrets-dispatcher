"""GitHub's REST spec and GraphQL schema, as the operations and mutations that the GitHub preset follows."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Self

from ..actions import MAX_ACTION, Action, Summary
from ..config import Operation
from ..fetch import Fetcher
from ..introspection import Introspection
from ..names import FieldPath, OperationName
from ..openapi import Components, Endpoint, Property, Spec
from ..paths import TemplatePath
from .request import RequestKey, RestRequest

GITHUB_REST = (
    "https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json"
)
GITHUB_GRAPHQL = "https://raw.githubusercontent.com/octokit/graphql-schema/main/schema.json"

# Secret and bulk body fields, which a generated write shows only when the spec
# lists their values (ADR 0019).
HIDDEN_FIELDS: frozenset[FieldPath] = frozenset(
    map(
        FieldPath,
        [
            # Secrets, and the webhook config that holds one.
            *[
                "secret",
                "encrypted_value",
                "access_token",
                "vcs_password",
                "oidc_token",
                "password",
                "credentials",
                "config",
            ],
            # Bulk content.
            *[
                "content",
                "tree",
                "manifests",
                "armored_public_key",
                "key",
                "signature",
                "sarif",
                "bundle",
                "output",
                "text",
            ],
        ],
    )
)


def shows(field: Property) -> bool:
    """Checks whether an approval may show the body field. A field in HIDDEN_FIELDS
    is shown only when the spec lists its values, as a reaction's content does."""
    return field.name not in HIDDEN_FIELDS or field.lists_values()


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
            tuple(dict.fromkeys(f.name for f in op.body_fields(components) if shows(f))),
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


def mutations(doc: Introspection) -> frozenset[str]:
    """Returns the names of the schema's mutations.

    Errors when the schema has no mutation type."""
    schema = doc.graphql_schema
    if (root := schema.mutation_root()) is None:
        raise SystemExit(f"{GITHUB_GRAPHQL} has no mutation type {schema.mutation_type.name}")
    return root.field_names()


@dataclass(frozen=True)
class GitHubSpec:
    """GitHub's REST spec and GraphQL schema, which the GitHub preset follows."""

    rest: dict[RequestKey, SpecOperation]
    mutations: frozenset[str]

    @classmethod
    def fetch(cls, fetcher: Fetcher) -> Self:
        rest = fetcher.document(GITHUB_REST, Spec)
        ops = (SpecOperation.of(e, rest.components) for e in rest.endpoints())
        return cls({o.request.key(): o for o in ops}, mutations(fetcher.document(GITHUB_GRAPHQL, Introspection)))

    def found(self, request: RestRequest | None) -> SpecOperation | None:
        """Returns the spec's operation for the REST request."""
        return self.rest.get(request.key()) if request else None

    def missing(self, declared: set[RequestKey]) -> list[SpecOperation]:
        """Returns the spec's REST operations that are not declared."""
        return [o for key, o in self.rest.items() if key not in declared]

    def lacking(self, declared: set[RequestKey]) -> Iterator[str]:
        """Yields each REST operation that is not declared."""
        for found in self.missing(declared):
            yield f"{found.name}: not declared, the spec has {found.request.method} {found.request.path}"
