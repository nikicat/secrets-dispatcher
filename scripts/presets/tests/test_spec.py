"""Checks what the GitHub check reads from a REST spec: names, {name*} paths, shown body fields and actions."""

from http import HTTPMethod

from ..github.request import RequestKey
from ..github.spec import SpecOperation
from ..names import FieldPath, OperationName
from ..openapi import Spec
from ..paths import TemplatePath

spec = Spec.model_validate(
    {
        "paths": {
            "/repos/{owner}/{repo}/contents/{path}": {
                "parameters": [{"$ref": "#/components/parameters/owner"}],
                "put": {
                    "operationId": "repos/create-or-update-file-contents",
                    "summary": "Create or update file contents.",
                    "parameters": [
                        {"$ref": "#/components/parameters/owner"},
                        {"name": "path", "in": "path", "x-multi-segment": True},
                    ],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "properties": {
                                        "message": {"type": "string"},
                                        "content": {"type": "string"},
                                    },
                                    "allOf": [{"$ref": "#/components/schemas/reaction"}],
                                }
                            }
                        }
                    },
                },
            },
            "/orgs/{org}/repos": {
                "post": {"operationId": "repos/create-in-org", "summary": "Create an organization repository"},
            },
        },
        "components": {
            "parameters": {"owner": {"name": "owner", "in": "path"}},
            "schemas": {
                "reaction": {"properties": {"content": {"enum": ["+1"]}, "message": {}}},
            },
        },
    }
)
put, post = (SpecOperation.of(e, spec.components) for e in spec.endpoints())

assert put.name == OperationName("repos.createOrUpdateFileContents")
assert put.request.path == TemplatePath("/repos/{owner}/{repo}/contents/{path*}")
assert put.request.key() == RequestKey(HTTPMethod.PUT, TemplatePath("/repos/{o}/{r}/contents/{p}").shape())
# A hidden field is shown only where the spec lists its values; a name shows once.
assert put.shown == (FieldPath("message"), FieldPath("content")), put.shown
assert put.asking().action == "Create or update file contents"
assert post.shown == ()
assert post.asking().action == "Create org repo"
assert post.asking().show == ()
