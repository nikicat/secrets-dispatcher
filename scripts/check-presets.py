#!/usr/bin/env python3
"""Checks docs/presets against the services' published specs (ADR 0019).

For GitHub, it checks that the REST spec has each operation's method and path.
It also checks that the spec's operation id for them matches the operation's
name, and that the GraphQL schema has each mutation. The git and OAuth
endpoints on github.com, GraphQL queries and the names of graphql.* operations
are not checked. For Slack, it checks that each method has a page in Slack's
method reference and that the name is the method.

Prints each problem and exits 1 when it prints any. Needs network access and
PyYAML.

    scripts/check-presets.py
"""

import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import NamedTuple, NotRequired, TypedDict

import yaml

GITHUB_REST = (
    "https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json"
)
GITHUB_GRAPHQL = "https://raw.githubusercontent.com/octokit/graphql-schema/main/schema.json"
SLACK_METHOD_PAGE = "https://docs.slack.dev/reference/methods/"
PRESETS = Path(__file__).resolve().parent.parent / "docs" / "presets"


# The keys of a preset's operation that this script reads. httpproxy.APIConfig and
# httpproxy.Operation in internal/httpproxy own the schema.
class Request(TypedDict):
    method: NotRequired[str]
    host: NotRequired[str]
    path: NotRequired[str]
    graphql: NotRequired[dict[str, str]]


class Operation(TypedDict):
    name: str
    request: Request


class SpecOperation(NamedTuple):
    path: str
    name: str


def fetch(url: str) -> str:
    with urllib.request.urlopen(url) as r:
        body: bytes = r.read()
        return body.decode()


def operations(preset: str) -> list[Operation]:
    api = yaml.safe_load((PRESETS / f"{preset}.yaml").read_text())["serve"]["http_apis"][0]
    ops: list[Operation] = api["operations"]
    return ops


class TemplatePath(str):
    """A path whose {name} segments are parameters, in a preset or in GitHub's spec."""

    def shape(self) -> str:
        """Returns the path with each {name} as {}, so templates compare by shape."""
        return re.sub(r"\{[^}]+\}", "{}", self)

    def spec_spelling(self) -> str:
        """Returns the path as the spec spells it, with each {name*} written {name}."""
        return re.sub(r"\{([^}]+)\*\}", r"{\1}", self)


def operation_name(operation_id: str) -> str:
    """Returns GitHub's operation id, such as repos/get-latest-release, as an
    operation name, such as repos.getLatestRelease."""
    return ".".join(re.sub(r"-([a-z0-9])", lambda m: m.group(1).upper(), part) for part in operation_id.split("/"))


def rest_operations() -> dict[tuple[str, str], SpecOperation]:
    """Returns GitHub's REST operations by their method and blanked path."""
    return {
        (method.upper(), TemplatePath(path).shape()): SpecOperation(path, operation_name(op["operationId"]))
        for path, methods in json.loads(fetch(GITHUB_REST))["paths"].items()
        for method, op in methods.items()
        if isinstance(op, dict) and "operationId" in op
    }


def graphql_mutations() -> set[str]:
    """Returns the names of GitHub's GraphQL mutations.

    Errors when the schema has no mutation type."""
    schema = json.loads(fetch(GITHUB_GRAPHQL))["__schema"]
    name = schema["mutationType"]["name"]
    for t in schema["types"]:
        if t["name"] == name:
            return {f["name"] for f in t["fields"]}
    raise SystemExit(f"{GITHUB_GRAPHQL} has no mutation type {name}")


def check_github(ops: list[Operation]) -> Iterator[str]:
    rest = rest_operations()
    mutations = graphql_mutations()
    for o in ops:
        r = o["request"]
        if "graphql" in r:
            ((op_type, field),) = r["graphql"].items()
            if op_type == "mutation" and field not in mutations:
                yield f"{o['name']}: no mutation {field}"
        elif r.get("host") == "api.github.com" and "method" in r:
            path = TemplatePath(r["path"])
            found = rest.get((r["method"], path.shape()))
            if not found:
                yield f"{o['name']}: no {r['method']} {r['path']}"
            elif found != SpecOperation(path.spec_spelling(), o["name"]):
                yield f"{o['name']} {r['path']}: the spec has {found.name} {found.path}"


def check_slack(ops: list[Operation]) -> Iterator[str]:
    for o in ops:
        method = o["request"]["path"].removeprefix("/api/")
        if method != o["name"]:
            yield f"{o['name']}: the method is {method}"
        url = SLACK_METHOD_PAGE + method
        try:
            fetch(url)
        except urllib.error.HTTPError as e:
            yield f"{o['name']}: {url} answers {e.code}"


CHECKS: dict[str, Callable[[list[Operation]], Iterator[str]]] = {"github": check_github, "slack": check_slack}

problems = [f"{preset} {problem}" for preset, check in CHECKS.items() for problem in check(operations(preset))]
if problems:
    print("\n".join(problems))
    sys.exit(1)
