"""Checks that --write reads back the one-line operations it writes."""

import yaml
from pydantic import ValidationError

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
assert FlowLine.parse(unshown.render(), ()) == unshown
assert FlowLine.parse("        - name: repos.update\n", ()) is None
assert shown.operation(op.showing(())) == op
assert unshown.operation(op).show == ()
try:
    FlowLine.parse('        - {name: x, show: [name], action: "X"}\n', (FieldPath("name"),))
except SystemExit:
    pass
else:
    raise AssertionError("a show key that is not last parsed")

# A request parses as one protocol, and a graphql key names one root field (ADR 0019).
for request in ({"method": "GET", "path": "/x", "git": "fetch"}, {"graphql": {"query": "a", "mutation": "b"}}):
    try:
        Operation.model_validate({"name": "x", "request": request})
    except ValidationError:
        pass
    else:
        raise AssertionError(f"{request} parsed")
