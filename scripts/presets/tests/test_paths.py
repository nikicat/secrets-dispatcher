"""Checks how path templates match requests and follow the spec's paths."""

from ..paths import TemplatePath

ref = TemplatePath("/repos/{owner}/{repo}/git/refs/{ref*}")
status = TemplatePath("/repos/{owner}/{repo}/commits/{ref*}/status")

assert TemplatePath.from_spec("/repos/{owner}/{repo}/git/refs/{ref}", frozenset({"ref"})) == ref
assert ref.shape() == TemplatePath("/repos/{o}/{r}/git/refs/{name}").shape()
assert ref.follows(TemplatePath("/repos/{owner}/{repo}/git/refs/{ref}"))
assert not TemplatePath("/repos/{owner}/{repo}/git/refs/{ref}").follows(ref)
assert ref.matches(("repos", "o", "r", "git", "refs", "heads", "fix"))
# A trailing {name*} also matches no segment, or a trailing slash, but no empty one.
assert ref.matches(("repos", "o", "r", "git", "refs"))
assert ref.matches(("repos", "o", "r", "git", "refs", ""))
assert not ref.matches(("repos", "o", "r", "git", "refs", "heads", ""))
assert not ref.matches(("repos", "o", "r", "git"))
assert not TemplatePath("/repos/{owner}/{repo}").matches(("repos", "o", ""))
assert ref.takes(TemplatePath("/repos/{owner}/{repo}/git/refs"))
assert not TemplatePath("/repos/{owner}/{repo}/git/refs").takes(ref)
assert status.matches(("repos", "o", "r", "commits", "a", "b", "status"))
assert not status.matches(("repos", "o", "r", "commits", "status"))
assert not status.matches(("repos", "o", "r", "commits", "", "status"))
assert not status.takes(TemplatePath("/repos/{owner}/{repo}/commits/status"))
assert ref.takes(TemplatePath("/repos/{owner}/{repo}/git/refs/heads/{branch}"))
assert not TemplatePath("/repos/{owner}/{repo}/git/refs/heads/{branch}").takes(ref)
assert TemplatePath("/event-subscriptions/{id}").root() == "event-subscriptions"
assert TemplatePath("/").root() == ""
try:
    _ = TemplatePath("/{a*}/{b*}").segments
except SystemExit:
    pass
else:
    raise AssertionError("a path with two {name*} parsed")
