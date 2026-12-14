"""Checks that --write reads back the one-line operations it writes."""

import yaml

from ..config import Operation
from ..editing import FlowLine
from ..names import FieldPath

op = Operation.model_validate(
    {
        "name": "repos.update",
        "request": {"method": "PATCH", "host": "api.github.com", "path": "/repos/{owner}/{repo}"},
        "action": "Update repo",
        "show": ["name", "private"],
    }
)
shown = FlowLine.of(op)
unshown = shown.showing(())

text = shown.render()
assert text == (
    '        - {name: repos.update, request: {method: PATCH, host: api.github.com, path: "/repos/{owner}/{repo}"},'
    ' action: "Update repo", show: [name, private]}\n'
), text
assert yaml.safe_load(text.strip())[0]["show"] == ["name", "private"]
assert Operation.model_validate(yaml.safe_load(text.strip())[0]) == op
assert FlowLine.parse(text, shown.show) == shown
assert FlowLine.parse(unshown.render(), None) == unshown
assert FlowLine.parse("        - name: repos.update\n", None) is None
assert shown.operation(op.showing(())) == op
assert unshown.operation(op).show is None
try:
    FlowLine.parse('        - {name: x, show: [name], action: "X"}\n', (FieldPath("name"),))
except SystemExit:
    pass
else:
    raise AssertionError("a show key that is not last parsed")
