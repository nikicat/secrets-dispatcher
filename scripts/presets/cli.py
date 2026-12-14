"""The command line: fetches the specs, runs --write when asked, and prints each preset's problems."""

import argparse
import sys
from collections.abc import Iterator
from typing import Protocol

from .config import Preset, PresetFile
from .fetch import fetching
from .github.check import GitHubCheck
from .github.preset import GitHubPreset
from .github.spec import GitHubSpec
from .slack import SlackCheck


class Check(Protocol):
    @property
    def preset(self) -> Preset: ...

    def problems(self, file: PresetFile) -> Iterator[str]: ...


def main(doc: str | None) -> None:
    """Exits 1 when any preset has a problem. The doc is the --help text."""
    parser = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--write",
        action="store_true",
        help="Adds the REST operations and mutations that the GitHub preset lacks and sets the show lists of one-line writes",
    )
    write: bool = parser.parse_args().write

    with fetching() as fetcher:
        github_spec = GitHubSpec.fetch(fetcher)
        if write:
            github = GitHubPreset(Preset.GITHUB.load())
            print(f"github: added {github.add_missing(github_spec)} operations", file=sys.stderr)
            print(f"github: showed the body of {github.show_bodies(github_spec)} operations", file=sys.stderr)
            github.write()
        checks: tuple[Check, ...] = (GitHubCheck(github_spec), SlackCheck(fetcher))
        problems = [f"{c.preset} {problem}" for c in checks for problem in c.problems(c.preset.load())]
    if problems:
        print("\n".join(problems))
        sys.exit(1)
