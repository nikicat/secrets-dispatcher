"""Checks what the GitHub check reads from a REST spec: names, {name*} paths, shown body fields and actions."""

import unittest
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


class SpecOperationTest(unittest.TestCase):
    def test_put(self) -> None:
        self.assertEqual(put.name, OperationName("repos.createOrUpdateFileContents"))
        self.assertEqual(put.request.path, TemplatePath("/repos/{owner}/{repo}/contents/{path*}"))
        self.assertEqual(
            put.request.key(), RequestKey(HTTPMethod.PUT, TemplatePath("/repos/{o}/{r}/contents/{p}").shape())
        )
        self.assertEqual(put.asking().action, "Create or update file contents")

    def test_shown(self) -> None:
        """The content field shows, although approvals otherwise hide that name, because the allOf
        schema lists its values. A field that two schemas name shows once."""
        self.assertEqual(put.shown, (FieldPath("message"), FieldPath("content")))

    def test_post(self) -> None:
        self.assertEqual(post.shown, ())
        self.assertEqual(post.asking().action, "Create org repo")
        self.assertEqual(post.asking().show, ())
