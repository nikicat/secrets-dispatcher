import argparse
import sys
from collections.abc import Iterator
from typing import Protocol

from .config import Preset
from .fetch import fetching
from .github.check import GitHubCheck
from .github.preset import GitHubPreset
from .github.spec import GitHubSpec
from .problem import Problem
from .slack import SlackCheck


class Check(Protocol):
    @property
    def preset(self) -> Preset: ...

    def problems(self) -> Iterator[Problem]: ...


def write_github(spec: GitHubSpec) -> None:
    github = GitHubPreset(Preset.GITHUB.load(), spec)
    print(f"{Preset.GITHUB}: added {github.add_missing()} operations", file=sys.stderr)
    print(f"{Preset.GITHUB}: showed the body of {github.show_bodies()} operations", file=sys.stderr)
    github.write()


def main(doc: str | None) -> None:
    """The doc is the --help text."""
    parser = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="edit the GitHub preset first, as described above")
    write: bool = parser.parse_args().write

    with fetching() as fetcher:
        github_spec = GitHubSpec.fetch(fetcher)
        if write:
            write_github(github_spec)
        checks: tuple[Check, ...] = (GitHubCheck(github_spec), SlackCheck(fetcher))
        problems = [f"{c.preset} {problem}" for c in checks for problem in c.problems()]
    if problems:
        print("\n".join(problems))
        sys.exit(1)
