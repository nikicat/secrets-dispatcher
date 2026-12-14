"""Checks how path templates match requests and follow the spec's paths."""

import unittest

from ..paths import TemplatePath

ref = TemplatePath("/repos/{owner}/{repo}/git/refs/{ref*}")
status = TemplatePath("/repos/{owner}/{repo}/commits/{ref*}/status")


class TemplatePathTest(unittest.TestCase):
    def test_spec_and_shape(self) -> None:
        self.assertEqual(TemplatePath.from_spec("/repos/{owner}/{repo}/git/refs/{ref}", frozenset({"ref"})), ref)
        self.assertEqual(ref.shape(), TemplatePath("/repos/{o}/{r}/git/refs/{name}").shape())
        self.assertTrue(ref.follows(TemplatePath("/repos/{owner}/{repo}/git/refs/{ref}")))
        self.assertFalse(TemplatePath("/repos/{owner}/{repo}/git/refs/{ref}").follows(ref))

    def test_matches(self) -> None:
        self.assertTrue(ref.matches(("repos", "o", "r", "git", "refs", "heads", "fix")))
        self.assertTrue(ref.matches(("repos", "o", "r", "git", "refs")))
        self.assertTrue(ref.matches(("repos", "o", "r", "git", "refs", "")))
        self.assertFalse(ref.matches(("repos", "o", "r", "git", "refs", "heads", "")))
        self.assertFalse(ref.matches(("repos", "o", "r", "git")))
        self.assertFalse(TemplatePath("/repos/{owner}/{repo}").matches(("repos", "o", "")))
        self.assertTrue(status.matches(("repos", "o", "r", "commits", "a", "b", "status")))
        self.assertFalse(status.matches(("repos", "o", "r", "commits", "status")))
        self.assertFalse(status.matches(("repos", "o", "r", "commits", "", "status")))

    def test_takes(self) -> None:
        self.assertTrue(ref.takes(TemplatePath("/repos/{owner}/{repo}/git/refs")))
        self.assertFalse(TemplatePath("/repos/{owner}/{repo}/git/refs").takes(ref))
        self.assertFalse(status.takes(TemplatePath("/repos/{owner}/{repo}/commits/status")))
        self.assertTrue(ref.takes(TemplatePath("/repos/{owner}/{repo}/git/refs/heads/{branch}")))
        self.assertFalse(TemplatePath("/repos/{owner}/{repo}/git/refs/heads/{branch}").takes(ref))

    def test_root(self) -> None:
        self.assertEqual(TemplatePath("/event-subscriptions/{id}").root(), "event-subscriptions")
        self.assertEqual(TemplatePath("/").root(), "")

    def test_two_multi_segment_names(self) -> None:
        with self.assertRaises(ValueError):
            TemplatePath("/{a*}/{b*}")
