"""An approval's action, which --write words from the summary that GitHub's spec gives an operation (ADR 0021)."""

import re

# The most characters of an action (ADR 0021).
MAX_ACTION = 40
# The scope that ends a summary, such as " for an organization". The target
# names it, by the path's parameters.
SUMMARY_SCOPE = re.compile(
    r" (?:for|in|from) (?:an?|the) (?:organization|org|repository|enterprise|user|app|authenticated (?:user|app))"
    r"(?=(?: \(Legacy\))?$)"
)
ARTICLE = re.compile(r"\b(?:an?|the) ")
# A leading verb in the third person, such as Updates.
THIRD_PERSON = re.compile(r"^(\w*[^\Ws])s\b")
ABBREVIATIONS = {
    "organizations": "orgs",
    "organization": "org",
    "repositories": "repos",
    "repository": "repo",
    "pull requests": "PRs",
    "pull request": "PR",
    "configurations": "configs",
    "configuration": "config",
}
ABBREVIATED = re.compile(rf"\b(?:{'|'.join(ABBREVIATIONS)})\b")


class Action(str):
    """What an approval says the operation does, such as "Create deployment"."""

    def fits(self) -> bool:
        """Checks whether the action has at most MAX_ACTION characters."""
        return len(self) <= MAX_ACTION


class Summary(str):
    """An operation's summary in GitHub's spec, such as "Create a deployment"."""

    @classmethod
    def of(cls, text: str) -> Summary:
        """Returns the summary without the spaces around it and its final period."""
        return cls(text.strip().removesuffix("."))

    def action(self) -> Action:
        """Returns the summary shortened, such as "Create deployment" for "Create a deployment"."""
        action = THIRD_PERSON.sub(r"\1", ARTICLE.sub("", SUMMARY_SCOPE.sub("", self)))
        return Action(ABBREVIATED.sub(lambda m: ABBREVIATIONS[m[0]], action))
