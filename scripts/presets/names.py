import fnmatch
import re
from enum import StrEnum
from typing import Self

from pydantic import GetCoreSchemaHandler
from pydantic_core import CoreSchema, core_schema

# A dash and the character that the camel-cased name capitalizes in its place.
DASHED = re.compile(r"-([a-z0-9])")
# Where a camelCase name starts a word, such as before Token in accessToken.
CAMEL_HUMP = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def words(name: str) -> list[str]:
    """Returns the lowercase words of a camelCase or snake_case name, such as
    [access, token] for accessToken and access_token."""
    return CAMEL_HUMP.sub("_", name).lower().split("_")


class Text(str):
    """A string of a preset or a spec, which a model reads strictly.

    Errors when YAML gives other than a string, as it does for an unquoted on or 1."""

    @classmethod
    def __get_pydantic_core_schema__(cls, source: object, handler: GetCoreSchemaHandler) -> CoreSchema:
        return core_schema.no_info_after_validator_function(cls, core_schema.str_schema(strict=True))


class FieldPath(Text):
    """A field that an approval shows, such as title or input.body (approval.FieldPath)."""

    @classmethod
    def under(cls, parent: FieldName, name: FieldName) -> Self:
        """Returns the path of a field of the parent's value, such as input.body."""
        return cls(f"{parent}.{name}")

    def leaf(self) -> FieldName:
        """Returns the name of the field that the path ends at, such as body for input.body."""
        return FieldName(self.rsplit(".", 1)[-1])


class FieldName(Text):
    """A field's own name in a REST body or a GraphQL input, such as access_token or accessToken."""

    def snake(self) -> str:
        """Returns the name in snake_case, as GitHub's REST spec spells it."""
        return "_".join(words(self))


class Template(Text):
    """A Go text/template, such as an operation's target (ADR 0024) or a lookup's format (ADR 0021)."""


class Host(Text):
    """A host that a request goes to, such as api.github.com."""


class OperationName(Text):
    """An operation's name in its API, such as repos.getLatestRelease."""

    @classmethod
    def from_operation_id(cls, operation_id: str) -> Self:
        """Returns the name for GitHub's operation id, such as repos.getLatestRelease for repos/get-latest-release."""
        return cls(".".join(DASHED.sub(lambda m: m[1].upper(), p) for p in operation_id.split("/")))


class LookupName(Text):
    """The name of an API's lookup, such as repository (ADR 0021)."""


class APIName(Text):
    """The name of a preset's API, such as github."""

    def qualify(self, name: OperationName) -> QualifiedName:
        return QualifiedName(f"{self}.{name}")


class QualifiedName(Text):
    """The name of an operation that a rule matches, such as github.repos.getLatestRelease (ADR 0020)."""


class OperationGlob(Text):
    """A glob of a rule over qualified names, such as github.repos.* (approval.Glob)."""

    def matches(self, name: QualifiedName) -> bool:
        return fnmatch.fnmatchcase(name, self)


class RootType(StrEnum):
    """A GraphQL operation type, which names the root type of the fields it calls."""

    QUERY = "query"
    MUTATION = "mutation"
