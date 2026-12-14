from typing import Protocol

from ..names import FieldName, words

# Secret and bulk fields by their snake_case names (ADR 0019).
HIDDEN_FIELDS = frozenset(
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
            # A migration archive's url may be pre-signed, so it works as a credential.
            "git_archive_url",
            "metadata_archive_url",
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
            "idp_certificate",
        ],
    ]
)
# The last words of other secrets' names, such as source_access_token or githubPat.
SECRET_WORDS = frozenset({"token", "password", "secret", "pat", "credentials"})


class ShownField(Protocol):
    """A field of a REST body or a GraphQL input that a write may show."""

    @property
    def name(self) -> FieldName: ...

    def lists_values(self) -> bool: ...


def secret(name: FieldName) -> bool:
    """Checks whether the last word of the name, in snake_case or camelCase, names a secret."""
    return words(name)[-1] in SECRET_WORDS


def shows(field: ShownField) -> bool:
    """Checks whether an approval may show the field, as ADR 0019's show rule says, by its snake_case or camelCase name."""
    return field.lists_values() or not (field.name.snake() in HIDDEN_FIELDS or secret(field.name))
