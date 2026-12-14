from collections.abc import Iterator
from dataclasses import dataclass

from ..config import Preset
from ..problem import Problem
from .preset import GitHubPreset
from .spec import GitHubSpec


@dataclass(frozen=True)
class GitHubCheck:
    spec: GitHubSpec
    preset = Preset.GITHUB

    def problems(self) -> Iterator[Problem]:
        return GitHubPreset(self.preset.load(), self.spec).problems()
