"""The fields of a GitHub write that its approval may show, by their names in the REST spec or the GraphQL schema."""

from typing import Protocol

from ..names import FieldName

# Secret and bulk fields by their snake_case names, which a generated write
# shows only when the spec lists their values (ADR 0019).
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


def shows(field: ShownField) -> bool:
    """Checks whether an approval may show the field, in either spelling. A
    hidden one is shown only when the spec lists its values, as a reaction's
    content does."""
    snake = field.name.snake()
    return field.lists_values() or (snake not in HIDDEN_FIELDS and snake.rsplit("_", 1)[-1] not in SECRET_WORDS)
