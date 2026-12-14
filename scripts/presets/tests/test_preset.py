import unittest
from http import HTTPMethod
from pathlib import Path

from ..actions import Summary
from ..config import PresetFile
from ..github.preset import GitHubPreset
from ..github.request import RestRequest
from ..github.schema import GitHubSchema
from ..github.spec import GitHubSpec, SpecOperation
from ..names import OperationName
from ..paths import TemplatePath
from ..problem import Problem
from .schema import mutation, schema

LABELS = "/repos/{owner}/{repo}/issues/{issue_number}/labels"
REMOVE_LABEL = f'        - {{name: issues.removeLabel, request: {{method: DELETE, host: api.github.com, path: "{LABELS}/{{name*}}"}}, action: "Remove label"}}\n'
REMOVE_ALL = f'        - {{name: issues.removeAllLabels, request: {{method: DELETE, host: api.github.com, path: "{LABELS}"}}, action: "Remove all labels"}}\n'
TEXT = """serve:
  http_apis:
    - name: github
      lookups:
        repository: &named {params: [id], request: {host: api.github.com, graphql: "query($id: ID!) { node(id: $id) { id } }"}, format: "{{.data.node.id}}"}
        issue: *named
        comment: *named
        node:
          params: [id]
          request: {host: api.github.com, graphql: "query($id: ID!) { node(id: $id) { ... on UniformResourceLocatable { url } ... on Label { url } ... on License { link: url } } }"}
          format: "{{.data.node.id}}"
        repositoryPath:
          params: [repository_id]
          request: {method: GET, host: api.github.com, path: "/repositories/{repository_id}"}
          format: "/repos/{{.full_name}}"
      aliases:
        - {host: api.github.com, prefix: "/repositories/{repository_id}", lookup: repositoryPath, as: "/repos/{owner}/{repo}"}
      operations:
        # Reads
        - {name: repos.get, request: {method: GET, host: api.github.com, path: "/repos/{owner}/{repo}"}}

        # Writes
WRITES
        # New tokens, keys and sign-in
        - {name: apps.resetToken, request: {method: PATCH, host: api.github.com, path: "/applications/{client_id}/token"}}
  rules:
    - name: github-new-tokens
      operation: [github.apps.resetToken]
    - name: github-reads
      operation:
        - github.repos.get
"""


def file(*writes: str) -> PresetFile:
    return PresetFile.parse(Path("github.yaml"), TEXT.replace("WRITES\n", "".join(writes)))


def preset(spec: GitHubSpec, *writes: str) -> GitHubPreset:
    return GitHubPreset(file(*writes), spec)


def spec_operation(method: HTTPMethod, name: str, path: str) -> SpecOperation:
    return SpecOperation(RestRequest(method, TemplatePath(path)), OperationName(name), Summary(f"Call {name}"), ())


def spec_of(*ops: SpecOperation, graphql: GitHubSchema | None = None) -> GitHubSpec:
    """Returns a spec of the operations and those that TEXT declares besides writes."""
    return GitHubSpec({o.request.key(): o for o in (*declared, *ops)}, graphql or schema())


def writes(github: GitHubPreset) -> list[str]:
    return [e.op.name for e in github.writes()]


declared = (
    spec_operation(HTTPMethod.GET, "repos.get", "/repos/{owner}/{repo}"),
    spec_operation(HTTPMethod.PATCH, "apps.resetToken", "/applications/{client_id}/token"),
)
remove_all = spec_operation(HTTPMethod.DELETE, "issues.removeAllLabels", LABELS)
remove_label = spec_operation(HTTPMethod.DELETE, "issues.removeLabel", f"{LABELS}/{{name*}}")
spec = spec_of(remove_all, remove_label)

STAR_REQUEST = "request: {host: api.github.com, graphql: {mutation: addStar}}"
STAR_TARGET = "target: '{{lookup \"node\" .input.starrableId}}'"


def star(show: str) -> str:
    return f'        - {{name: graphql.addStar, {STAR_REQUEST}, action: "Add star", {STAR_TARGET}, show: [{show}]}}\n'


HAND_STAR = (
    f'        - {{name: graphql.addStar, {STAR_REQUEST}, action: "Star", {STAR_TARGET}, show: [input.starrableId]}}\n'
)
stars = spec_of(
    remove_all,
    graphql=schema(mutation("addStar", "Adds a star to a Starrable.", "starrableId: ID!", "note: String")),
)


class GitHubPresetTest(unittest.TestCase):
    def test_bare_prefix_first(self) -> None:
        """An operation at the bare prefix goes before one whose trailing {name*} would also take its requests."""
        github = preset(spec, REMOVE_LABEL)
        github.add(remove_all)
        self.assertEqual(writes(github), ["issues.removeAllLabels", "issues.removeLabel"])
        github = preset(spec, REMOVE_ALL)
        github.add(remove_label)
        self.assertEqual(writes(github), ["issues.removeAllLabels", "issues.removeLabel"])
        self.assertEqual(list(preset(spec, REMOVE_ALL, REMOVE_LABEL).problems()), [])

    def test_bare_prefix_after(self) -> None:
        """The check reports the bare-prefix operation after the {name*} one."""
        self.assertEqual(
            list(preset(spec, REMOVE_LABEL, REMOVE_ALL).problems()),
            [Problem("issues.removeAllLabels", "issues.removeLabel comes first and takes its requests")],
        )

    def test_alias_and_lookup(self) -> None:
        """The alias and the lookup declare no operation, so GitHubPreset.problems and add_missing read none of their paths."""
        self.assertEqual([str(a.prefix) for a in file().api.aliases], ["/repositories/{repository_id}"])
        github = preset(spec_of(remove_label), REMOVE_LABEL)
        self.assertEqual(list(github.problems()), [])
        self.assertEqual(github.add_missing(), 0)

    def test_mutation(self) -> None:
        """A mutation goes last among the writes. add_missing and show_bodies set the show list of a
        generated mutation, and leave a hand-declared one's alone."""
        github = preset(stars, REMOVE_ALL)
        self.assertEqual(github.add_missing(), 1)
        self.assertEqual(github.writes()[-1].lines, [star("input.starrableId, input.note")])
        self.assertEqual(list(github.problems()), [])
        github = preset(stars, REMOVE_ALL, star("input.starrableId"))
        self.assertEqual(
            list(github.problems()),
            [Problem("graphql.addStar", "shows [input.starrableId], the schema has [input.starrableId, input.note]")],
        )
        self.assertEqual(github.show_bodies(), 1)
        github = preset(stars, REMOVE_ALL, HAND_STAR)
        self.assertEqual(list(github.problems()), [])
        self.assertEqual(github.show_bodies(), 0)
