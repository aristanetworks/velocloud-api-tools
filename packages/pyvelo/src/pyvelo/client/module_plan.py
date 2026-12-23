"""The plan of one module write and the result of a stored one, as each is shown."""

import functools
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import Any, Literal, override

from pydantic import MISSING

from pyvelo.client.derived_refs import (
    PlanWarning,
    RefChange,
)
from pyvelo.client.enums.configuration import python_module_name
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleBase,
)
from pyvelo.core import VcoModel
from pyvelo.core.names import ChangeNames, named_path, shown_value
from pyvelo.core.narrowing import is_list
from pyvelo.core.path import ItemPart, Path, PathPart
from pyvelo.core.rebase import (
    ItemMove,
    ItemPlace,
    PairedList,
    RawChange,
    item_text,
)
from pyvelo.core.response_check import (
    PlannedChange,
    ServerChange,
)
from pyvelo.core.show import MOVES_SHOWN, moves_text, shown, shown_together

type WriteOperation = Literal["none", "update", "insert"]


@dataclass(frozen=True)
class MissingDefaults:
    """The template ``defaults`` a profile QoS segment lacks."""

    segment: str
    """The segment's name."""
    segment_id: object
    names: tuple[str, ...]
    """The missing template entries, in template order."""
    repaired: bool
    """Whether this plan adds them to its payload."""


@dataclass(frozen=True)
class ModulePlan:
    """What a save of one module writes."""

    name: str
    operation: WriteOperation
    data: dict[str, Any]
    """The payload; the raw data as read when *operation* is ``none``."""
    refs: dict[str, Any] | None
    """The complete refs to send, or None to leave refs out.

    None whenever *operation* is ``none``, and for a module that never carried data.
    """
    changes: tuple[RawChange, ...]
    """The caller's changes, relative to the raw data with the reconciled segments.

    A profile module's are relative to the raw data plus the entries added to
    it (``module.additions``), so an added entry nobody edited is no change.
    """
    reconciled_segments: tuple[str, ...]
    """The profile's segments that the edge module, as read or as edited, does not
    have."""
    legacy_keys: tuple[Path, ...] = ()
    """Where the raw data has keys that the VCO does not know and a write drops.

    Always listed; a write also lists each as a ``-`` change. A plan that would
    write nothing else is ``none`` and leaves them.
    """
    overrides_turned_on: tuple[Path, ...] = ()
    """Each section or item whose override flag this write turns on.

    From this write on the edge layer's own values apply there and the
    profile's no longer do; nothing is copied from the profile. A flag inside a
    list that is written whole is part of that list's change and is not listed.
    """
    model: type[VcoModel] | None = None
    """The class of the module's data: that of the data planned when it is a
    model, else that of ``module.data`` when it is one. It tells ``render`` which
    values are secrets; a plan made from a dict still has it."""
    ref_changes: tuple[RefChange, ...] = ()
    """The ref rows the edit adds and removes, from the difference of the owners."""
    warnings: tuple[PlanWarning, ...] = ()
    """What disagrees in the module as read about its refs, and the plan leaves as it
    is."""
    added_segments: tuple[str, ...] = ()
    """The names of the segments added to the module that the payload holds."""
    repair_defaults: bool = True
    """The ``repair_defaults`` that ``plan_module`` was called with; a rebase of the
    plan keeps it."""
    missing_defaults: tuple[MissingDefaults, ...] = ()
    """The segments of a profile QoS module that lack template ``defaults``, one entry
    each.

    ``repaired`` says whether the payload has the missing entries.
    """
    as_read: VcoModel | None = dataclass_field(default=None, repr=False, compare=False)
    """The module as read, parsed: the baseline this plan compared the data with.

    It is the raw data with an edge's placeholders and a profile's additions
    (``read_data(...).model``), so a check of the same module as read (the
    references of a ``ConfigState`` plan) takes it and parses nothing again.
    None for a plan of a module with no raw data, and for one planned from a
    mapping. It is the one object the plan used: do not change it. A plan made
    from this one (a rebase, the hub rows) keeps it.
    """
    unconditional: bool = False
    """Send the update of a module that has no version, which the VCO then writes
    whatever is stored.

    ``update_request`` refuses such an update without it. It changes nothing for
    a module with a version, or for an insert.
    """
    planned: VcoModel | None = dataclass_field(default=None, repr=False, compare=False)
    """The module's data as planned: a copy, taken when the plan was made.

    ``named`` finds in it the item a path names, so the text of a plan kept
    while the data is edited further still names each item as it was when the
    plan was made. None for a plan made from a mapping. Do not change it. A
    plan made from this one (the hub rows) keeps it; a rebase plans again, and
    has the rebased data.
    """
    paired_lists: Mapping[Path, PairedList] = dataclass_field(
        default_factory=dict[Path, PairedList], repr=False, compare=False
    )
    """How ``changes`` paired the items of each keyed list, by the list's path.

    It is recorded while the changes are made (``raw_changes``), for each
    list whose changes are made item by item. ``named`` and ``shown_change``
    find by it the item a change names, so what shows a change pairs nothing
    again and reads no name as a selector. Do not change it. A plan made from
    this one keeps it, with ``changes``.
    """

    @override
    def __repr__(self) -> str:
        return (
            f"ModulePlan(name={self.name!r}, operation={self.operation!r}, "
            f"changes={len(self.changes)})"
        )

    def named(self, path: Path, *, removed: bool = False) -> Path:
        """*path* as pyvelo shows it: fields by attribute, items by what names them.

        *path* is one of this plan's: it names a field by the key the VCO uses
        and an item by its key as read (``changes``, ``legacy_keys``,
        ``overrides_turned_on``). An item is shown as the data as planned names
        it, so a change inside a renamed rule is shown under the rule's new
        name, and the path names the rule in the data the caller holds. An
        item the plan removes, and all below it, is shown as the data as read
        names it; give *removed* where the change removes what *path* names,
        since an item added under the key of one removed has its name
        (``ChangeNames``). An item is found by how the changes paired the
        list it is in (``paired_lists``) and never by reading its name as a
        selector, so a path never names another item; a position still shown
        (nothing else names the item alone) is its position in the data it is
        shown in.

        A plan that lacks one of the two (it was made from a mapping, or of a
        module that never carried data) shows the path in the one the state
        asks for, and by the class of the data where it lacks that: the fields
        are named, and each item keeps the key it is written with.
        """
        names = self._change_names
        if names is not None:
            return names.path(path, removed=removed)
        data = self.as_read if removed else self.planned
        return named_path(path, self.model if data is None else data)

    @functools.cached_property
    def _change_names(self) -> ChangeNames | None:
        """What names the paths between the data as read and as planned.

        None for a plan that lacks one of the two. It is made once for the
        plan and keeps what it finds for each list, so the lines of a plan do
        not each read the lists again.
        """
        read, edited = self.as_read, self.planned
        if read is None or edited is None:
            return None
        return ChangeNames(read, edited, self.paired_lists)

    def _shown_items(self, items: Path) -> Callable[[ItemPart], ItemPart]:
        """What shows an item of the keyed list at *items*, as a change names it.

        The item an added one is placed after, each item of a move, and each
        name of an order entry: an item of the list as planned, shown by the
        part ``named`` shows it by (``ChangeNames.items``). The list is named
        in one pass, so the names of all the items of a long list cost about
        the list once. A plan that lacks the data as read or as planned
        keeps each name as written.
        """
        names = self._change_names
        found = None if names is None else names.items(items)
        return (lambda item: item) if found is None else found

    @staticmethod
    def _named_place(
        place: ItemPlace, name: Callable[[ItemPart], ItemPart]
    ) -> ItemPlace:
        """*place*, with the item it is after shown by *name*."""
        if place.after is None:
            return place
        return ItemPlace(name(place.after))

    @staticmethod
    def _named_names(names: object, name: Callable[[ItemPart], ItemPart]) -> object:
        """*names*, the item names of an order entry, each shown by *name*.

        Each is the text ``Path`` writes an item in (``item_text``); it is read
        back as that item and written as *name* shows it. A text that does
        not read as an item (an entry made by hand) is kept as written.
        """
        if not is_list(names):
            return names
        shown_names: list[object] = []
        for text in names:
            part: PathPart | None = None
            if isinstance(text, str):
                try:
                    part = Path.parse(f"[{text}]").parts[0]
                except ValueError:
                    part = None
            shown_names.append(
                text if part is None or isinstance(part, str) else item_text(name(part))
            )
        return shown_names

    @classmethod
    def _named_moves(
        cls, moves: Sequence[ItemMove], name: Callable[[ItemPart], ItemPart]
    ) -> tuple[ItemMove, ...]:
        """*moves*, with each item shown by *name*."""
        return tuple(
            ItemMove(name(move.item), cls._named_place(move.place, name))
            for move in moves
        )

    def shown_change(self, change: RawChange) -> RawChange:
        """*change*, one of ``changes``, as pyvelo shows it.

        The path is shown by ``named`` (as the data as read names it where the
        change removes what it names). The item a place is after, the items
        of a move and the values of an order entry (the item names in the
        order read and in the new order) are items of the list as planned,
        each shown by the part ``named`` shows that item by
        (``_shown_items``). A value is written by ``shown_value``, with its
        keys by attribute name and every secret in it as ``"***"``; the change
        given keeps the values. ``render`` writes each line from it but an
        order line, which names only the moves it prints, by the same
        ``_shown_items``; ``ConfigState.get_field_changes`` is made of them.
        """
        path = self.named(change.path, removed=change.after is MISSING)
        if change.moves is not None:
            name = self._shown_items(change.path)
            return RawChange(
                path,
                self._named_names(change.before, name),
                self._named_names(change.after, name),
                moves=self._named_moves(change.moves, name),
            )
        place = change.place
        if place is not None:
            items = Path(change.path.parts[:-1])
            place = self._named_place(place, self._shown_items(items))
        return RawChange(
            path,
            shown_value(change.before, self.model, change.path),
            shown_value(change.after, self.model, change.path),
            place=place,
        )

    def shown_names(self, items: Path, names: object) -> object:
        """*names*, the item names of the keyed list at *items*, each as shown.

        *names* is what an order entry holds for the list (``RawChange`` and
        the write check's entries): the text of each item, named as the
        changes name it. Each is written as ``named`` shows that item in the
        list as planned, as the values of an order entry are in
        ``shown_change``. They are returned as they are where the data has
        no keyed list at *items* (the texts are then no item names), and by
        a plan that lacks the data as read or as planned.
        """
        names_of = self._change_names
        found = None if names_of is None else names_of.items(items)
        return names if found is None else self._named_names(names, found)

    def _change_line(self, change: RawChange) -> str:
        """The line of ``render`` for *change*, as ``shown_change`` shows it.

        The secrets are found by the path as the change has it, in the VCO's
        keys. Of an order entry only the moves the line prints are named:
        the rest are counted.
        """
        if change.moves is not None:
            name = self._shown_items(change.path)
            printed = self._named_moves(change.moves[:MOVES_SHOWN], name)
            moves = (*printed, *change.moves[MOVES_SHOWN:])
            return f"  ~ {self.named(change.path)}: order: {moves_text(moves)}"
        seen = self.shown_change(change)
        if seen.after is MISSING:
            return f"  - {seen.path}"
        if seen.before is MISSING:
            place = "" if seen.place is None else f" ({seen.place})"
            text = shown(seen.after, model=self.model, path=change.path)
            return f"  + {seen.path}{place}: {text}"
        old, new = shown_together(
            seen.before, seen.after, model=self.model, path=change.path
        )
        return f"  ~ {seen.path}: {old} -> {new}"

    def render(self) -> str:
        """The plan as text: a headline, then a line for each change.

        The headline names the module by its python name (``business_policy``
        for the module the VCO calls ``QOS``). A path names a field by its
        attribute and an item by its name (``named``), and is one ``apply``
        takes as ``path``; an object is written with its keys by attribute
        name.

        ``+ path: value`` is a key or an item that is added; an item added to a
        keyed list has its place after the path, ``(first)`` or ``(after
        other)``. ``- path`` is one that is removed. ``~ path: before -> after``
        is a value that changes. ``~ path: order: moves`` is a keyed list whose
        items change place: it names up to five moves, each with its new place,
        and counts the rest. A value is shown as JSON, cut to 80 characters;
        the two values of a ``~`` line are cut where they first differ. A
        secret is shown as ``"***"``; the changes keep the real values.

        A ref row the edit adds or removes is ``+ refs <name> (<segment>):
        <value>`` or ``- refs <name> (<segment>): <value>``, without the
        segment for a row of the module; the row of a provider is named by
        the provider's field, ``+ refs <path>: <value>`` (``ref_lines``).
        ``refs: sent as read`` says an update or insert sends refs with no
        row changed, and ``warning: <message>`` is something about the refs
        as read that the plan leaves as it is.
        ``added segments: A, B`` names the segments the pipeline added to a
        profile module, which are no change from it. ``repaired defaults:
        Guest: A, B`` names, for a segment, the ``defaults`` entries the
        payload adds from the template; ``missing defaults:`` is the same
        line for entries the plan leaves out (nothing else to write, or the
        repair off).
        """
        lines = [f"{python_module_name(self.name)}: {self.operation}"]
        lines.extend(self._change_line(change) for change in self.changes)
        lines.extend(self.ref_lines())
        if self.reconciled_segments:
            label = "missing" if self.operation == "none" else "reconciled"
            lines.append(f"  {label} segments: {', '.join(self.reconciled_segments)}")
        if self.added_segments:
            lines.append(f"  added segments: {', '.join(self.added_segments)}")
        for missing in self.missing_defaults:
            label = "repaired" if missing.repaired else "missing"
            lines.append(
                f"  {label} defaults: {missing.segment}: {', '.join(missing.names)}"
            )
        lines.extend(
            f"  override turned on: {self.named(path)} (the edge's own values "
            "apply there from now on, and the profile's no longer do)"
            for path in self.overrides_turned_on
        )
        if self.legacy_keys and self.operation == "none":
            lines.append(
                "  legacy keys (dropped when the module is written): "
                + ", ".join(self.named(path, removed=True) for path in self.legacy_keys)
            )
        lines.extend(f"  warning: {warning.message}" for warning in self.warnings)
        return "\n".join(lines)

    def named_owner(self, owner: Path, *, added: bool) -> Path:
        """*owner*, a provider's field (``RefChange.owner``), as pyvelo shows it.

        *added* says which data *owner* is a path of, which is the
        ``RefChange.added`` of the change it comes from. The owner of a row
        the plan adds names each item by its key in the data as planned, and
        is shown as that data names it (``named_path``). It is not given to
        ``named``, which reads an item's key in the data as read: where a
        segment takes the name another had as read, that would be the other
        segment. The owner of a row the plan removes names each item by its
        key as read, and is shown as ``named`` shows what a change removes:
        in the data as planned where the item is still there, so a provider
        changed in a renamed segment has both its rows at one path, and in
        the data as read where the item is gone.

        A ref line and the provider's field change both show the field by
        this, so they show one path.
        """
        if not added:
            return self.named(owner, removed=True)
        return named_path(owner, self.model if self.planned is None else self.planned)

    def ref_lines(self) -> list[str]:
        """The lines of ``render`` about the refs sent.

        A line for each row added or removed, named by ``ref_row_name``. The
        row of a provider (a row whose ``RefChange.owner`` is set) is named by
        the provider's field, as ``named_owner`` shows it: ``+ refs
        segments[Guest].dns.primary_provider.service: <value>``. Any other
        row is named by its ref name, with its segment where it is of one:
        ``- refs deviceSettings:backHaulEdge (Guest): <value>``. A write
        error names the row the same way (``ref_entry``).
        """
        lines: list[str] = []
        for change in self.ref_changes:
            sign = "+" if change.added else "-"
            lines.append(f"  {sign} refs {self.ref_row_name(change)}: {change.value}")
        if self.refs is not None and not self.ref_changes:
            lines.append("  refs: sent as read")
        return lines

    def ref_row_name(self, change: RefChange) -> str:
        """The row of *change*, one of ``ref_changes``, as the plan's line names it.

        A provider's row (``RefChange.owner`` set) is named by the provider's
        field, as ``named_owner`` shows it:
        ``segments[Guest].dns.primary_provider.service``. Any other row is
        named by its ref name, with its segment's name where it is of one:
        ``deviceSettings:backHaulEdge (Guest)``.
        """
        if change.owner is not None:
            return str(self.named_owner(change.owner, added=change.added))
        if change.segment is not None:
            return f"{change.name} ({change.segment})"
        return change.name

    def ref_change_of(self, change: PlannedChange | ServerChange) -> RefChange | None:
        """The row of ``ref_changes`` that *change*, a refs entry of a write, is.

        The check of a write makes the entry of a row the plan adds with
        nothing as read and the row as meant, and of a row it removes with the
        row as read and nothing as meant, under the row's ref name; the entry
        is that row of the plan, in that direction. None for any other entry:
        a server change (a row the VCO added or dropped on its own), a row sent
        as read (read and meant both the row), one no row of the plan is, and
        a change of the data.
        """
        if (
            not isinstance(change, PlannedChange)
            or change.part != "refs"
            or not change.path.parts
        ):
            return None
        if change.as_read is MISSING and change.intended is not MISSING:
            added, row = True, change.intended
        elif change.intended is MISSING and change.as_read is not MISSING:
            added, row = False, change.as_read
        else:
            return None
        name = change.path.parts[0]
        return next(
            (
                ref
                for ref in self.ref_changes
                if ref.added == added and ref.name == name and ref.row == row
            ),
            None,
        )

    def ref_entry(self, change: PlannedChange | ServerChange) -> str:
        """*change*, a refs entry of a write, as a write error's line names it.

        A row of the plan (``ref_change_of``) is named as the plan's line
        names it, then its identity as that line has it (a logical ID, a
        segment ID or an object ID, never the row's content):
        ``refs deviceSettings:backHaulEdge (Guest) <logical ID>``. Any other
        entry keeps its path as the check wrote it, the ref's name and the
        row's identity as stored; a row the VCO added or dropped has its
        segment by the segment's logical ID there:
        ``refs "deviceSettings:backHaulEdge"[<logical ID>,<segment's logical ID>]``.
        """
        ref = self.ref_change_of(change)
        if ref is None:
            return f"refs {change.path}"
        return f"refs {self.ref_row_name(ref)} {ref.value}"


@dataclass(frozen=True)
class ModuleWrite[M: ConfigurationModuleBase]:
    """A module write that is stored as planned."""

    name: str
    operation: WriteOperation
    module: M
    """The module as stored; the module given when nothing was sent."""
    plan: ModulePlan
    applied: tuple[PlannedChange, ...] = ()
    left_out: tuple[PlannedChange, ...] = ()
    """Planned changes the VCO stores otherwise than as sent
    (``ResponseCheck.left_out``)."""
    server_changes: tuple[ServerChange, ...] = ()

    @override
    def __repr__(self) -> str:
        return (
            f"ModuleWrite(name={self.name!r}, operation={self.operation!r}, "
            f"applied={len(self.applied)}, left_out={len(self.left_out)}, "
            f"server_changes={len(self.server_changes)})"
        )
