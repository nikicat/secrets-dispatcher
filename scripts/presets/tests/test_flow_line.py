"""Checks that a one-line operation reads back as it was written."""

import unittest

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


class FlowLineTest(unittest.TestCase):
    def test_round_trip(self) -> None:
        text = shown.render()
        self.assertEqual(
            text,
            '        - {name: repos.update, request: {method: PATCH, host: api.github.com, path: "/repos/{owner}/{repo}"},'
            ' action: "Update repo", show: [name, private]}\n',
        )
        self.assertEqual(yaml.safe_load(text.strip())[0]["show"], ["name", "private"])
        self.assertEqual(Operation.model_validate(yaml.safe_load(text.strip())[0]), op)
        self.assertEqual(FlowLine.parse(text, shown.show), shown)
        self.assertEqual(FlowLine.parse(unshown.render(), ()), unshown)
        self.assertIsNone(FlowLine.parse("        - name: repos.update\n", ()))

    def test_show_key_not_last(self) -> None:
        with self.assertRaises(SystemExit):
            FlowLine.parse('        - {name: x, show: [name], action: "X"}\n', (FieldPath("name"),))

    def test_one_protocol(self) -> None:
        """A request parses as one protocol, and a graphql key names one root field (ADR 0019)."""
        for request in ({"method": "GET", "path": "/x", "git": "fetch"}, {"graphql": {"query": "a", "mutation": "b"}}):
            with self.subTest(request=request), self.assertRaises(ValidationError):
                Operation.model_validate({"name": "x", "request": request})
