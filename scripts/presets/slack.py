"""The Slack preset's check, against Slack's method reference."""

from collections.abc import Iterator
from dataclasses import dataclass

from .config import Operation, Preset, PresetFile
from .fetch import Fetcher
from .names import OperationName

SLACK_METHOD_PAGE = "https://docs.slack.dev/reference/methods/"
# The path that a method's request goes to, before the method's name.
METHOD_PATH = "/api/"


def method(o: Operation) -> OperationName:
    """Returns the Slack method that the operation's request calls."""
    return OperationName((o.request.path or "").removeprefix(METHOD_PATH))


@dataclass(frozen=True)
class SlackCheck:
    fetcher: Fetcher
    preset = Preset.SLACK

    def problems(self, file: PresetFile) -> Iterator[str]:
        """Yields each operation whose name is not its method, or whose method has no page in the reference."""
        for o in file.operations:
            if (called := method(o)) != o.name:
                yield f"{o.name}: the method is {called}"
            url = SLACK_METHOD_PAGE + called
            if not (page := self.fetcher.page(url)).is_success:
                yield f"{o.name}: {url} answers {page.status_code}"
