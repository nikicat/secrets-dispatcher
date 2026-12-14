"""The requests that a GitHub operation declares: a REST method and path, or a GraphQL root field."""

from collections.abc import Iterable, Iterator
from http import HTTPMethod
from typing import TYPE_CHECKING, NamedTuple, Self

from ..config import Operation, Request
from ..names import Host, OperationName, RootType
from ..paths import PathShape, TemplatePath

if TYPE_CHECKING:
    from .spec import GitHubSpec

GITHUB_API = Host("api.github.com")
# The first path segments of GitHub APIs in preview, which the REST spec does not
# have yet, such as event streams (docs.github.com/integrations/how-tos/using-github-event-streams).
PREVIEW_ROOTS = frozenset({"event-subscriptions"})


class RequestKey(NamedTuple):
    """Names one REST operation, whatever its parameters are called."""

    method: HTTPMethod
    shape: PathShape


class RestRequest(NamedTuple):
    """A request to GitHub's REST API, as an operation describes it."""

    method: HTTPMethod
    path: TemplatePath

    @classmethod
    def of(cls, r: Request) -> Self | None:
        """Returns the operation's REST request, or None for a request to another
        host or protocol."""
        if r.host != GITHUB_API or r.method is None or r.path is None:
            return None
        return cls(r.method, r.path)

    def key(self) -> RequestKey:
        return RequestKey(self.method, self.path.shape())

    def config(self) -> Request:
        """Returns the request as the preset declares it."""
        return Request(method=self.method, host=GITHUB_API, path=self.path)

    def takes(self, other: RestRequest) -> bool:
        """Checks whether the other request, whatever its parameters hold, matches this one."""
        return self.method is other.method and self.path.takes(other.path)

    def rest_keys(self) -> frozenset[RequestKey]:
        return frozenset({self.key()})

    def problems(self, name: OperationName, spec: GitHubSpec) -> Iterator[str]:
        """Yields where the spec disagrees with the operation of this name. A path
        under PREVIEW_ROOTS may be missing from it."""
        found = spec.rest.get(self.key())
        if not found:
            if self.path.root() not in PREVIEW_ROOTS:
                yield f"{name}: no {self.method} {self.path}"
        elif found.name != name or not self.path.follows(found.request.path):
            yield f"{name} {self.path}: the spec has {found.name} {found.request.path}"


class GraphQLRoot(NamedTuple):
    """A root field of GitHub's GraphQL schema, as an operation calls it."""

    type: RootType
    field: str

    @classmethod
    def of(cls, r: Request) -> Self | None:
        """Returns the operation's root field, or None for a request of another protocol.

        Errors when the request names other than one query or mutation."""
        if r.graphql is None:
            return None
        ((op_type, field),) = r.graphql.items()
        return cls(op_type, field)

    def rest_keys(self) -> frozenset[RequestKey]:
        return frozenset()

    def problems(self, name: OperationName, spec: GitHubSpec) -> Iterator[str]:
        """Yields where the schema disagrees with the operation of this name. Queries are not checked."""
        if self.type is RootType.MUTATION and self.field not in spec.mutations:
            yield f"{name}: no mutation {self.field}"


def github_request(r: Request) -> RestRequest | GraphQLRoot | None:
    """Returns the operation's request to GitHub's GraphQL or REST API, or None
    for a request to another host."""
    return GraphQLRoot.of(r) or RestRequest.of(r)


def declared_keys(ops: Iterable[Operation]) -> set[RequestKey]:
    """Returns the REST operations that the GitHub preset's operations declare."""
    return {k for o in ops if (r := github_request(o.request)) for k in r.rest_keys()}
