from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Self

from ..actions import Action, Description
from ..config import Operation
from ..names import FieldName, FieldPath, OperationName, Template
from ..problem import Problem
from .lookups import ID_LOOKUPS, NodeLookup
from .request import GraphQLRoot

if TYPE_CHECKING:
    from .preset import PresetEntry


@dataclass(frozen=True)
class TargetField:
    """The ID field of a mutation's input that its target names (ADR 0019)."""

    path: FieldPath
    lookup: NodeLookup

    @classmethod
    def of(cls, arg: FieldName, field: FieldName) -> Self:
        return cls(FieldPath.under(arg, field), ID_LOOKUPS.get(field, NodeLookup.NODE))

    def template(self) -> Template:
        return Template(f'{{{{lookup "{self.lookup}" .{self.path}}}}}')


@dataclass(frozen=True)
class SpecMutation:
    """A mutation of GitHub's GraphQL schema whose input names a node by a required ID."""

    request: GraphQLRoot
    description: Description
    # The top-level fields of its input that an approval may show.
    shown: tuple[FieldPath, ...]
    target: TargetField

    @property
    def name(self) -> OperationName:
        return self.request.name()

    def action(self) -> Action:
        """Returns the description's first sentence shortened when it fits, or else the name in words."""
        action = self.description.summary().action()
        return action if action.fits() else Action.of_name(self.request.field)

    def operation(self) -> Operation:
        """Returns the mutation as a preset declares one that runs unasked."""
        return Operation(name=self.name, request=self.request.config(), target=self.target.template())

    def asking(self) -> Operation:
        """Returns the mutation as a preset declares a write.

        Errors when neither the description nor the name fits an action."""
        return self.operation().asking(self.action().fitting(self.name), self.shown)

    def reads(self) -> bool:
        return False

    def takes(self, e: PresetEntry) -> bool:
        """A mutation takes no other operation's requests, so it goes last."""
        return False

    def taken_by(self, e: PresetEntry) -> bool:
        return False

    def generated(self, e: PresetEntry) -> bool:
        """Checks whether the entry was written from the mutation. Other entries
        were written by hand."""
        return self.action().fits() and e.written_from(self.asking())

    def respecified(self, e: PresetEntry) -> PresetEntry | None:
        """Returns the entry with the schema's show list, or None when the
        entry was written by hand or already shows that list."""
        return e.showing(self.shown) if self.generated(e) else None

    def show_problem(self, e: PresetEntry) -> Problem | None:
        """Reports a generated entry whose show list differs from the schema's."""
        if self.generated(e) and e.op.show != self.shown:
            return Problem(e.op.name, f"shows [{', '.join(e.op.show)}], the schema has [{', '.join(self.shown)}]")
        return None
