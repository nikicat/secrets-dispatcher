#!/usr/bin/env python3
"""Checks that check-presets.py --write reads back the one-line operations it writes."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import yaml


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_presets", Path(__file__).with_name("check-presets.py"))
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


cp = load()
op = {
    "name": "repos.update",
    "request": {"method": "PATCH", "host": cp.GITHUB_API, "path": cp.Quoted("/repos/{owner}/{repo}")},
}
shown = cp.FlowLine.of({**op, "action": cp.Quoted("Update repo")}, (cp.FieldPath("name"), cp.FieldPath("private")))
unshown = shown.showing(())

text = shown.render()
assert text == (
    '        - {name: repos.update, request: {method: PATCH, host: api.github.com, path: "/repos/{owner}/{repo}"},'
    ' action: "Update repo", show: [name, private]}\n'
), text
assert yaml.safe_load(text.strip())[0]["show"] == ["name", "private"]
assert cp.FlowLine.parse(text, shown.show) == shown
assert cp.FlowLine.parse(unshown.render(), None) == unshown
assert cp.FlowLine.parse("        - name: repos.update\n", None) is None
try:
    cp.FlowLine.parse('        - {name: x, show: [name], action: "X"}\n', (cp.FieldPath("name"),))
except SystemExit:
    pass
else:
    raise AssertionError("a show key that is not last parsed")
