"""Path templates whose {name} and {name*} segments are parameters, and how a request's path matches them (ADR 0019)."""

import itertools
import re
from dataclasses import dataclass
from enum import Enum, auto
from functools import cached_property
from typing import Self


class AnyParam(Enum):
    """Stands for a parameter in a PathShape, whatever its name, and whether it
    is written {name} or {name*}."""

    PARAM = auto()


type PathShape = tuple[str | AnyParam, ...]


class FreshValue:
    """A parameter's value in a sample request, which no literal segment spells."""


type RequestParts = tuple[str | FreshValue, ...]

# The part after a trailing slash.
EMPTY_PART = ""
# The parts that an empty trailing {name*} leaves: none, or a trailing slash.
TRAILING_EMPTY: tuple[RequestParts, ...] = ((), (EMPTY_PART,))

# A {name} or {name*} segment, with its name and its star.
PARAM_SEGMENT = re.compile(r"\{([^{}*]+)(\*?)\}")


class LiteralSegment(str):
    """A segment of a path template that a request spells as it is."""

    multi = False

    def shape(self) -> str | AnyParam:
        return str(self)

    def match(self, left: RequestParts) -> RequestParts | None:
        """Returns the request's parts left after the segment takes its parts
        from the start, or None when it does not match them."""
        return left[1:] if left and left[0] == self else None

    def samples(self, spans: range) -> list[RequestParts]:
        """Returns the parts that the segment stands for in sample requests."""
        return [(self,)]

    def follows(self, spec: Segment) -> bool:
        """Checks whether the segment spells the spec's segment in its place."""
        return self == spec


@dataclass(frozen=True)
class ParamSegment:
    """A {name} segment of a path template, which takes one segment."""

    name: str
    multi = False

    def __str__(self) -> str:
        return f"{{{self.name}}}"

    def shape(self) -> str | AnyParam:
        return AnyParam.PARAM

    def match(self, left: RequestParts) -> RequestParts | None:
        """Takes one part, which may not be empty."""
        return left[1:] if left and left[0] != EMPTY_PART else None

    def samples(self, spans: range) -> list[RequestParts]:
        return [(FreshValue(),)]

    def follows(self, spec: Segment) -> bool:
        return self == spec


@dataclass(frozen=True)
class RestSegment(ParamSegment):
    """A {name*} segment of a path template, which takes one or more segments,
    or none when trailing (ADR 0019)."""

    # How many segments follow it in its path.
    after: int
    multi = True

    def __str__(self) -> str:
        return f"{{{self.name}*}}"

    @property
    def trailing(self) -> bool:
        return self.after == 0

    def match(self, left: RequestParts) -> RequestParts | None:
        """Takes all but the last self.after parts, at least one and none empty.
        A trailing one also takes no part, or a trailing slash's empty part."""
        if self.trailing and left in TRAILING_EMPTY:
            return ()
        n = len(left) - self.after
        return left[n:] if n >= 1 and EMPTY_PART not in left[:n] else None

    def samples(self, spans: range) -> list[RequestParts]:
        """Returns one sample for each count of segments in spans, and for a
        trailing one the empty values too."""
        counted: list[RequestParts] = [tuple(FreshValue() for _ in range(n)) for n in spans]
        return [*TRAILING_EMPTY, *counted] if self.trailing else counted

    def follows(self, spec: Segment) -> bool:
        """A {name*} may stand for a parameter that the spec leaves one segment."""
        return spec in (self, ParamSegment(self.name))


type Segment = LiteralSegment | ParamSegment | RestSegment
type Segments = tuple[Segment, ...]


def parse_segment(text: str, after: int) -> Segment:
    """Returns the segment, which the given number of segments follow in its path."""
    if m := PARAM_SEGMENT.fullmatch(text):
        name, star = m.groups()
        return RestSegment(name, after) if star else ParamSegment(name)
    return LiteralSegment(text)


class TemplatePath(str):
    """A path whose {name} segments are parameters, in a preset or in GitHub's spec."""

    @classmethod
    def from_spec(cls, path: str, multi_segment: frozenset[str]) -> Self:
        """Returns the spec's path with each parameter that takes several segments written {name*}."""
        return cls(PARAM_SEGMENT.sub(lambda m: f"{{{m[1]}*}}" if m[1] in multi_segment else m[0], path))

    @cached_property
    def segments(self) -> Segments:
        """Errors when the path holds two {name*}, as httpproxy.PathTemplate does."""
        parts = [s for s in self.split("/") if s]
        segments = tuple(parse_segment(s, len(parts) - 1 - i) for i, s in enumerate(parts))
        if sum(s.multi for s in segments) > 1:
            raise SystemExit(f"{self}: a path may hold only one {{name*}}")
        return segments

    def root(self) -> str:
        """Returns the first segment as the path spells it, or an empty string for /."""
        return self.split("/")[1]

    def shape(self) -> PathShape:
        return tuple(s.shape() for s in self.segments)

    def follows(self, spec: TemplatePath) -> bool:
        """Checks whether the path spells the spec's, where a {name*} may stand
        for a {name}."""
        return len(self.segments) == len(spec.segments) and all(
            s.follows(t) for s, t in zip(self.segments, spec.segments, strict=True)
        )

    def matches(self, left: RequestParts) -> bool:
        """Checks whether a request with the given parts matches the path, as
        httpproxy.PathTemplate.match decides it (ADR 0019)."""
        for s in self.segments:
            rest = s.match(left)
            if rest is None:
                return False
            left = rest
        return not left

    def takes(self, other: TemplatePath) -> bool:
        """Checks whether every request to the other path, whatever plain values
        its parameters hold, matches this path."""
        # Past one more segment than this path has, no answer changes.
        spans = range(1, len(self.segments) + 2)
        requests = itertools.product(*(s.samples(spans) for s in other.segments))
        return all(self.matches(tuple(itertools.chain.from_iterable(r))) for r in requests)
