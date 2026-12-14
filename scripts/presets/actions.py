"""An approval's action, one line of plain text (ADR 0021)."""

import re
from collections.abc import Iterable

from .names import CAMEL_HUMP, Text, words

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
# An action that stops before its object: at most one word, or a last word that is a preposition.
DANGLING = re.compile(r"^\S*$| (?:to|from|for|by|on|in|of|with|into|as|at)$")
# Where a description's first sentence ends.
SENTENCE_END = re.compile(r"(?<=\.)\s|\n")
# The words that open some mutations' descriptions, before the verb.
THIS_MUTATION = "This mutation "
# The words of a description that say nothing of what a mutation acts on, such as new in "Creates a new label".
FILLER = re.compile(r"\b(?:existing|given|new) ")
# The phrase that ends a description when it names what the mutation acts on
# only by an interface, such as " to an assignable object" or " to a starrable".
PLACEHOLDER = re.compile(
    r"(?: (?:to|from|for|on) (?:(?:an?|the) )?\w+able"
    r"| (?:(?:to|from|for|on) )?(?:(?:an?|the) )?(?:\w+ )?(?:object|subject)s?)$"
)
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
        """Returns the text with its long words abbreviated and its first letter capitalized."""
        text = ABBREVIATED.sub(lambda m: ABBREVIATIONS[m[0]], text)
        return cls(text[:1].upper() + text[1:])

    @classmethod
    def of_name(cls, name: str) -> Action:
        """Returns a camelCase name as words, such as "Add star" for addStar."""
        return cls.of(" ".join(words(name)))

    def fits(self) -> bool:
        """Checks whether the action fits an approval (ADR 0021) and ends in its object."""
        return len(self) <= MAX_ACTION and not DANGLING.search(self)

    def fitting(self, subject: str) -> Action:
        """Returns the action. Errors when it does not fit, naming the subject."""
        if not self.fits():
            raise SystemExit(
                f"{subject}: the action {self!r} is longer than {MAX_ACTION} characters or ends before its object;"
                " declare it by hand"
            )
        return self


def plain_verbs(text: str) -> str:
    """Returns the text with its leading verb in the plain form, such as Apply for Applies."""
    return THIRD_PERSON.sub(lambda m: m["stem"] + ("y" if m["ies"] else ""), text)


class Summary(Text):
    """An operation's summary in GitHub's spec, such as "Create a deployment"."""

    @classmethod
    def of(cls, text: str) -> Summary:
        """Returns the summary without the spaces around it and its final period."""
        return cls(text.strip().removesuffix("."))

    def action(self) -> Action:
        """Returns the summary shortened, such as "Create deployment" for "Create a deployment"."""
        action = plain_verbs(ARTICLE.sub("", SUMMARY_SCOPE.sub("", self)))
        return Action.of(COORDINATED_VERB.sub(lambda m: m["first"] + plain_verbs(m["verb"]), action))


class TypeNames:
    """A GraphQL schema's type names, as its descriptions spell them, such as ProjectColumn or Pull Request."""

    def __init__(self, names: Iterable[str]) -> None:
        spelled = (CAMEL_HUMP.sub(" ?", re.escape(n)) for n in sorted(names, key=len, reverse=True))
        self.named = re.compile(rf"(?<= )(?P<type>{'|'.join(spelled)})\b(?: object\b)?")

    def in_words(self, text: str) -> str:
        """Returns the text with each type name in lowercase words, without the
        word object after it, such as "pins an issue comment"."""
        return self.named.sub(lambda m: " ".join(words(m["type"].replace(" ", ""))), text)


class Description(str):
    """A mutation's description in GitHub's schema, with its type names in words,
    such as "Adds a card to a project column."."""

    @classmethod
    def of(cls, text: str, types: TypeNames) -> Description:
        """Returns the description with the schema's type names in words."""
        return cls(types.in_words(text))

    def summary(self) -> Summary:
        """Returns the first sentence without its opening "This mutation ".
        Filler words such as new are dropped, and so is a closing phrase that
        names the object only by an interface, such as "to a starrable"."""
        first = SENTENCE_END.split(self.strip(), maxsplit=1)[0].removeprefix(THIS_MUTATION)
        return Summary.of(PLACEHOLDER.sub("", FILLER.sub("", first.removesuffix("."))))
