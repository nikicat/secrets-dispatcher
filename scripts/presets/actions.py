"""An approval's action, which --write words from the summary that GitHub's spec gives an operation (ADR 0021)."""

import re

from .names import Text, words

# The most characters of an action (ADR 0021).
MAX_ACTION = 40
# The scope that ends a summary, such as " for an organization". The target
# names it, by the path's parameters.
SUMMARY_SCOPE = re.compile(
    r" (?:for|in|from) (?:an?|the) (?:organization|org|repository|enterprise|user|app|authenticated (?:user|app))"
    r"(?=(?: \(Legacy\))?$)"
)
ARTICLE = re.compile(r"\b(?:an?|the) ")
# A leading verb in the third person, such as Updates, Applies or Dismisses,
# by its stem and whether it ends in ies.
THIRD_PERSON = re.compile(r"^(?P<stem>\w+?)(?:(?P<ies>ies)|(?<=ss|sh|ch|.x|.z)es|(?<!s)s)\b")
# A second verb joined to the first, such as updates in "Create or updates".
COORDINATED_VERB = re.compile(r"^(?P<first>\w+ (?:or|and) )(?P<verb>\w+)")
# Where a description's first sentence ends.
SENTENCE_END = re.compile(r"(?<=\.)\s|\n")
# The words that open some mutations' descriptions, before the verb.
THIS_MUTATION = "This mutation "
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


class Action(Text):
    """What an approval says the operation does, such as "Create deployment"."""

    @classmethod
    def of(cls, text: str) -> Action:
        """Returns the text with its first letter capitalized."""
        return cls(text[:1].upper() + text[1:])

    @classmethod
    def of_name(cls, name: str) -> Action:
        """Returns a camelCase name as words, such as "Add star" for addStar."""
        return cls.of(ABBREVIATED.sub(lambda m: ABBREVIATIONS[m[0]], " ".join(words(name))))

    def fits(self) -> bool:
        """Checks whether the action is not empty and has at most MAX_ACTION characters."""
        return 0 < len(self) <= MAX_ACTION


def plain_verb(third_person: re.Match[str]) -> str:
    """Returns the plain form of a verb that THIRD_PERSON matched, such as Apply for Applies."""
    return third_person["stem"] + ("y" if third_person["ies"] else "")


class Summary(Text):
    """An operation's summary in GitHub's spec, such as "Create a deployment"."""

    @classmethod
    def of(cls, text: str) -> Summary:
        """Returns the summary without the spaces around it and its final period."""
        return cls(text.strip().removesuffix("."))

    def action(self) -> Action:
        """Returns the summary shortened, such as "Create deployment" for "Create a deployment"."""
        action = ARTICLE.sub("", SUMMARY_SCOPE.sub("", self))
        action = THIRD_PERSON.sub(plain_verb, action)
        action = COORDINATED_VERB.sub(lambda m: m["first"] + THIRD_PERSON.sub(plain_verb, m["verb"]), action)
        return Action.of(ABBREVIATED.sub(lambda m: ABBREVIATIONS[m[0]], action))


class Description(str):
    """A mutation's description in GitHub's schema, such as "Adds a star to a Starrable."."""

    def summary(self) -> Summary:
        """Returns the first sentence, without "This mutation " before its verb."""
        return Summary.of(SENTENCE_END.split(self.strip(), maxsplit=1)[0].removeprefix(THIS_MUTATION))
