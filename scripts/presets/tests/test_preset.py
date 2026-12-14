"""Checks where --write places an operation in the GitHub preset, and what the check reports of their order."""

from http import HTTPMethod
from pathlib import Path

from ..actions import Summary
from ..config import PresetFile
from ..github.preset import GitHubPreset, Section
from ..github.request import RestRequest
from ..github.spec import GitHubSpec, SpecOperation
from ..names import OperationName
from ..paths import TemplatePath

LABELS = "/repos/{owner}/{repo}/issues/{issue_number}/labels"
REMOVE_LABEL = f'        - {{name: issues.removeLabel, request: {{method: DELETE, host: api.github.com, path: "{LABELS}/{{name*}}"}}, action: "Remove label"}}\n'
REMOVE_ALL = f'        - {{name: issues.removeAllLabels, request: {{method: DELETE, host: api.github.com, path: "{LABELS}"}}, action: "Remove all labels"}}\n'
TEXT = """serve:
  http_apis:
    - name: github
      lookups:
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
        # New tokens and keys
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


def preset(*writes: str) -> GitHubPreset:
    return GitHubPreset(file(*writes))


def spec_operation(method: HTTPMethod, name: str, path: str) -> SpecOperation:
    return SpecOperation(RestRequest(method, TemplatePath(path)), OperationName(name), Summary(name), ())


def spec_of(*ops: SpecOperation) -> GitHubSpec:
    """Returns a spec of the operations and those that TEXT declares besides writes."""
    return GitHubSpec({o.request.key(): o for o in (*declared, *ops)}, frozenset())


def writes(github: GitHubPreset) -> list[str]:
    return [e.op.name for e in github.sections[Section.WRITES].entries]


declared = (
    spec_operation(HTTPMethod.GET, "repos.get", "/repos/{owner}/{repo}"),
    spec_operation(HTTPMethod.PATCH, "apps.resetToken", "/applications/{client_id}/token"),
)
remove_all = spec_operation(HTTPMethod.DELETE, "issues.removeAllLabels", LABELS)
remove_label = spec_operation(HTTPMethod.DELETE, "issues.removeLabel", f"{LABELS}/{{name*}}")
spec = spec_of(remove_all, remove_label)

# A trailing {name*} also matches the bare prefix, so --write puts that operation first.
github = preset(REMOVE_LABEL)
github.add(remove_all)
assert writes(github) == ["issues.removeAllLabels", "issues.removeLabel"], writes(github)
github = preset(REMOVE_ALL)
github.add(remove_label)
assert writes(github) == ["issues.removeAllLabels", "issues.removeLabel"], writes(github)
problems = list(preset(REMOVE_ALL, REMOVE_LABEL).problems(spec))
assert problems == [], problems

# The check reports the bare-prefix operation after the {name*} one.
problems = list(preset(REMOVE_LABEL, REMOVE_ALL).problems(spec))
assert problems == ["issues.removeAllLabels: issues.removeLabel comes first and takes its requests"], problems

# The alias and the lookup declare no operation, so the check and --write read none of their paths.
assert [str(a.prefix) for a in file().api.aliases] == ["/repositories/{repository_id}"]
github = preset(REMOVE_LABEL)
assert list(github.problems(spec_of(remove_label))) == []
assert github.add_missing(spec_of(remove_label)) == 0
