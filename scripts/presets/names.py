"""Names that a preset gives its hosts, APIs, operations and shown fields."""

import re
from enum import StrEnum
from typing import Self

# A dash and the character that the camel-cased name capitalizes in its place.
DASHED = re.compile(r"-([a-z0-9])")
# Where a camelCase name starts a word, such as before Token in accessToken.
CAMEL_HUMP = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def words(name: str) -> list[str]:
    """Returns the lowercase words of a camelCase or snake_case name, such as
    [access, token] for accessToken and access_token."""
    return CAMEL_HUMP.sub("_", name).lower().split("_")


class FieldPath(str):
    """A field that an approval shows, such as title or input.body (approval.FieldPath)."""


class FieldName(str):
    """A field's own name in a REST body or a GraphQL input, such as access_token or accessToken."""

    def snake(self) -> str:
        """Returns the name in snake_case, as GitHub's REST spec spells it."""
        return "_".join(words(self))


class Template(str):
    """A Go text/template that an operation's approval renders, such as its target (ADR 0024)."""


class Host(str):
    """A host that a request goes to, such as api.github.com."""


class OperationName(str):
    """An operation's name in its API, such as repos.getLatestRelease."""

    @classmethod
    def from_operation_id(cls, operation_id: str) -> Self:
        """Returns the name for GitHub's operation id, such as repos.getLatestRelease for repos/get-latest-release."""
        return cls(".".join(DASHED.sub(lambda m: m[1].upper(), p) for p in operation_id.split("/")))


class LookupName(str):
    """The name of an API's lookup, such as repository (ADR 0021)."""


class APIName(str):
    """The name of a preset's API, such as github."""

    def qualify(self, name: OperationName) -> str:
        """Returns the name that a rule matches, such as github.repos.getLatestRelease (ADR 0020)."""
        return f"{self}.{name}"


class RootType(StrEnum):
    """A GraphQL operation type, which names the root type of the fields it calls."""

    QUERY = "query"
    MUTATION = "mutation"
