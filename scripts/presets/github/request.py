"""The requests that a GitHub operation declares: a REST method and path, or a GraphQL root field."""

from collections.abc import Iterable, Iterator
from http import HTTPMethod
from typing import TYPE_CHECKING, NamedTuple, Self

from ..config import GitRequest, GraphQLRequest, Operation, PlainRequest, Request, RootField
from ..names import Host, OperationName, RootType
from ..paths import PathShape, TemplatePath

if TYPE_CHECKING:
    from .spec import GitHubSpec

GITHUB_API = Host("api.github.com")
# How the name of an operation that calls a GraphQL root field starts.
GRAPHQL_PREFIX = "graphql."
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
    def of(cls, r: Request) -> RestRequest | None:
        """Returns the operation's REST request, or None for a request to another
        host or protocol."""
        return found.rest() if (found := github_request(r)) else None

    def __str__(self) -> str:
        return f"{self.method} {self.path}"

    def rest(self) -> Self:
        return self

    def key(self) -> RequestKey:
        return RequestKey(self.method, self.path.shape())

    def config(self) -> PlainRequest:
        """Returns the request as the preset declares it."""
        return PlainRequest(method=self.method, host=GITHUB_API, path=self.path)

    def takes(self, other: RestRequest) -> bool:
        """Checks whether the other request, whatever its parameters hold, matches this one."""
        return self.method is other.method and self.path.takes(other.path)

    def spec_key(self) -> SpecKey:
        return self.key()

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

    def __str__(self) -> str:
        return f"{self.type} {self.field}"

    def rest(self) -> None:
        return None

    def name(self) -> OperationName:
        """Returns the name of the operation that calls it, such as graphql.addStar."""
        return OperationName(f"{GRAPHQL_PREFIX}{self.field}")

    def config(self) -> GraphQLRequest:
        """Returns the request as the preset declares it."""
        return GraphQLRequest(host=GITHUB_API, graphql=RootField({self.type: self.field}))

    def spec_key(self) -> SpecKey:
        return self

    def problems(self, name: OperationName, spec: GitHubSpec) -> Iterator[str]:
        """Yields where the schema disagrees with the operation of this name. Queries are not checked."""
        if self.type is RootType.MUTATION and not spec.has_mutation(self):
            yield f"{name}: no {self}"


# What names an operation of GitHub's REST spec or GraphQL schema, whatever the preset calls it.
type SpecKey = RequestKey | GraphQLRoot
type GitHubRequest = RestRequest | GraphQLRoot


class GitHubRequests:
    """Reads an operation's request as one to GitHub's REST or GraphQL API, or
    None for a plain request to another host or a git request."""

    def plain(self, r: PlainRequest) -> GitHubRequest | None:
        return RestRequest(r.method, r.path) if r.host == GITHUB_API else None

    def graphql(self, r: GraphQLRequest) -> GitHubRequest | None:
        return GraphQLRoot(r.graphql.type, r.graphql.field)

    def git(self, r: GitRequest) -> GitHubRequest | None:
        return None


def github_request(r: Request) -> GitHubRequest | None:
    return r.read(GitHubRequests())


def declared_keys(ops: Iterable[Operation]) -> set[SpecKey]:
    """Returns the operations of the specs that the GitHub preset's operations declare."""
    return {r.spec_key() for o in ops if (r := github_request(o.request))}
