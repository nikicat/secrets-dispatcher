"""The GitHub preset's check, against the spec that the run fetched."""

from collections.abc import Iterator
from dataclasses import dataclass

from ..config import Preset, PresetFile
from .preset import GitHubPreset
from .spec import GitHubSpec


@dataclass(frozen=True)
class GitHubCheck:
    spec: GitHubSpec
    preset = Preset.GITHUB

    def problems(self, file: PresetFile) -> Iterator[str]:
        return GitHubPreset(file).problems(self.spec)
