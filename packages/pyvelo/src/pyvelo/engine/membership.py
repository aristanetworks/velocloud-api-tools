"""Group lists naming the sibling rows that name the group, written together."""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import cast

from pyvelo.engine import layers
from pyvelo.engine.grammar import unparse
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.engine.pairing import ListKeys
from pyvelo.engine.parsed import Statement
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Place, Scope, field_place, item_place, variant
from pyvelo.engine.records import (
    DEFAULT_REPLACES_PROFILE,
    PROFILE_NEEDED_TO_OVERRIDE,
    DocumentError,
    Note,
)
from pyvelo.engine.schema import Field, List, Object
from pyvelo.engine.templates import taken_over_row
from pyvelo.engine.validate import MemberLists, field_used, memberships

type Pair = tuple[str, int | str]
type Rows = list[dict[str, Json]]


def _disagrees(port: str, group: Json) -> str:
    """Why a write stating *port* in *group* differently on the two sides is refused."""
    return (
        f"this document states {port} on VLAN {group} differently in the port's "
        "vlanIds and in the VLAN's interface list, so the save would leave the "
        f"port's VLANs and the VLAN's port list disagreeing; change {port}'s "
        f"vlanIds (or untaggedVlan), or state VLAN {group}'s interface list to match"
    )


def _rows(value: Value) -> Rows:
    return (
        [cast("dict[str, Json]", r) for r in value if is_dict(r)]
        if is_list(value)
        else []
    )


def running(rows: MemberLists, edge: Value, profile: Value) -> Rows:
    """The rows an edge runs: its own, then the profile's it does not name."""
    own, by = _rows(edge), rows.declared.named_by
    names = [r.get(by) for r in own]
    return [*own, *(r for r in _rows(profile) if r.get(by) not in names)]


def _row_object(rows: MemberLists, row: dict[str, Json]) -> Object | None:
    node = rows.rows.node
    if not isinstance(node, List):
        return None
    chosen = variant(Place(Path(), node.item, None), row)
    return (
        chosen.node if chosen is not None and isinstance(chosen.node, Object) else None
    )


def _counts(rows: MemberLists, row: dict[str, Json], scope: Scope) -> Field | None:
    obj = _row_object(rows, row)
    named = None if obj is None else obj.by_wire_or_key.get(rows.declared.by)
    if obj is None or named is None or not field_used(named, (obj, row), (), scope):
        return None
    return named


def _held_groups(rows: MemberLists, row: dict[str, Json], scope: Scope) -> list[Json]:
    named = _counts(rows, row, scope)
    held = ABSENT if named is None else named.held_value(row)
    return list(held) if is_list(held) else []


def _off(port: str, group: Json) -> str:
    return (
        f"{port} is disabled, and a disabled port is on no VLAN's interface list "
        f"while its vlanIds stay as they are, so naming it on VLAN {group}'s list "
        f"would leave the list and the port disagreeing; change {port}'s vlanIds "
        "instead, or enable it"
    )


def _pairs(rows: MemberLists, running_rows: Rows, scope: Scope) -> set[Pair]:
    found: set[Pair] = set()
    for row in running_rows:
        name = row.get(rows.declared.named_by)
        if isinstance(name, str):
            found.update(
                (name, g)
                for g in _held_groups(rows, row, scope)
                if isinstance(g, int | str)
            )
    return found


def _listed(rows: MemberLists, groups: Rows) -> set[Pair]:
    found: set[Pair] = set()
    for group in groups:
        key, members = group.get(rows.declared.key), group.get(rows.declared.members)
        if isinstance(key, int | str) and is_list(members):
            found.update((m, key) for m in members if isinstance(m, str))
    return found


def holders(place: Place) -> Iterator[Place]:
    """Each object reached from *place* through object fields that declares one."""
    obj = place.node
    if not isinstance(obj, Object):
        return
    if memberships(obj):
        yield place
    for named in obj.fields:
        if isinstance(named.node, Object):
            yield from holders(field_place(place, named))


def disagreements(
    here: Place, held: Value, profile: Value, scope: Scope
) -> list[tuple[Path, list[Json], list[Json]]]:
    """Each stored member list unlike its rows' groups; no profile: own rows alone."""
    obj = here.node
    if not isinstance(obj, Object) or not is_dict(held):
        return []
    found: list[tuple[Path, list[Json], list[Json]]] = []
    for rows in memberships(obj):
        if rows.declared.layer != scope.layer:
            continue
        theirs = profile.get(rows.rows.wire, ABSENT) if is_dict(profile) else ABSENT
        ran = running(rows, held.get(rows.rows.wire, ABSENT), theirs)
        pairs, order = _pairs(rows, ran, scope), _names(rows, ran)
        groups = _rows(held.get(rows.groups.wire))
        for index, group in enumerate(groups):
            key = cast("int | str", group.get(rows.declared.key))
            members = group.get(rows.declared.members)
            listed = list(members) if is_list(members) else []
            wanted: list[Json] = [m for m in order if (m, key) in pairs]
            if not is_dict(profile):
                unknown = [m for m in listed if m not in order]
                wanted = sorted(
                    [*unknown, *wanted],
                    key=lambda m: listed.index(m) if m in listed else len(listed),
                )
            if sorted(map(str, listed)) != sorted(map(str, wanted)):
                path = _member_path(here, rows, groups, index, scope)
                found.append((path, listed, wanted))
    return found


def _names(rows: MemberLists, ran: Rows) -> list[str]:
    return [n for r in ran if isinstance(n := r.get(rows.declared.named_by), str)]


def follows(  # noqa: PLR0913, PLR0917 (the holder, what is stated, held and said)
    here: Place,
    obj: Object,
    stated: Mapping[str, Statement],
    held: Value,
    scope: Scope,
    said: Callable[[Path], bool],
) -> set[Path]:
    """The places a statement of one side of a membership writes on the other."""
    found = set[Path]()
    body = held if is_dict(held) else {}
    for rows in memberships(obj):
        if rows.declared.layer != scope.layer:
            continue
        groups = _rows(body.get(rows.groups.wire))
        if rows.groups.attr in stated:
            names = set(
                _named(unparse(stated[rows.groups.attr]), rows.declared.members)
            )
            for index, group in enumerate(groups):
                if said(_member_path(here, rows, groups, index, scope)):
                    names.update(m for m, _ in _listed(rows, [group]))
            found.update(_moved(here, rows, _rows(body.get(rows.rows.wire)), names))
        if rows.rows.attr in stated:
            found.update(
                _member_path(here, rows, groups, index, scope)
                for index in range(len(groups))
            )
    return found


def _named(value: Json, members: str) -> list[str]:
    if is_list(value):
        return [n for item in value for n in _named(item, members)]
    if not is_dict(value):
        return []
    listed = value.get(members)
    found = [m for m in listed if isinstance(m, str)] if is_list(listed) else []
    return [
        *found,
        *(n for v in value.values() if is_dict(v) for n in _named(v, members)),
    ]


def _moved(here: Place, rows: MemberLists, own: Rows, names: set[str]) -> set[Path]:
    at = here.path.child(FieldStep(rows.rows.wire))
    if names and not own:
        return {at}
    mine = {n for r in own if isinstance(n := r.get(rows.declared.named_by), str)}
    return {
        at.child(ItemStep(n)).child(FieldStep(rows.declared.by))
        if n in mine
        else at.child(ItemStep(n))
        for n in names
    }


def _member_path(
    here: Place, rows: MemberLists, groups: Rows, index: int, scope: Scope
) -> Path:
    at = field_place(here, rows.groups)
    step = ListKeys(at, cast("list[Json]", groups), scope).step(
        cast("list[Json]", groups), index
    )
    return at.path.child(step).child(FieldStep(rows.declared.members))


def _row_path(
    here: Place, rows: MemberLists, own: Rows, index: int, scope: Scope
) -> Path:
    at = field_place(here, rows.rows)
    step = ListKeys(at, cast("list[Json]", own), scope).step(
        cast("list[Json]", own), index
    )
    return at.path.child(step).child(FieldStep(rows.declared.by))


def written_together(  # noqa: PLR0913, PLR0917 (the holder, both copies, the write and what it states)
    here: Place,
    obj: Object,
    held: tuple[Value, Value],
    result: dict[str, Json],
    stated: Callable[[Path], bool],
    scope: Scope,
    *,
    known: bool,
    notes: list[Note],
) -> dict[str, Json]:
    """*result* with each side of its memberships following the other's change."""
    stored, profile = held
    before = stored if is_dict(stored) else {}
    for rows in memberships(obj):
        if rows.declared.layer == scope.layer:
            theirs = profile.get(rows.rows.wire, ABSENT) if is_dict(profile) else ABSENT
            write = _Write(here, rows, stated, scope, known=known, notes=notes)
            result = write.together(before, result, theirs)
    return result


@dataclass(frozen=True, slots=True)
class _Write:
    here: Place
    rows: MemberLists
    stated: Callable[[Path], bool]
    scope: Scope
    known: bool
    notes: list[Note]

    def together(
        self, before: dict[str, Json], result: dict[str, Json], theirs: Value
    ) -> dict[str, Json]:
        rows, scope = self.rows, self.scope
        was = running(rows, before.get(rows.rows.wire, ABSENT), theirs)
        now = running(rows, result.get(rows.rows.wire, ABSENT), theirs)
        p_was, p_now = _pairs(rows, was, scope), _pairs(rows, now, scope)
        old_groups = _rows(before.get(rows.groups.wire))
        written, n_was = self.new_groups(old_groups, result, (p_was, p_now, now))
        if written is not None:
            result = {**result, rows.groups.wire: cast("Json", written)}
        groups = _rows(result.get(rows.groups.wire))
        n_now = _listed(rows, groups)
        p_add, p_gone = p_now - p_was, p_was - p_now
        n_add, n_gone = n_now - n_was, n_was - n_now
        clash = (p_add & n_gone) | (p_gone & n_add)
        if clash:
            name, key = min(clash, key=str)
            self.refuse(self.here.path.child(FieldStep(rows.rows.wire)), name, key)
        if p_add or p_gone:
            written = self.groups(groups, (p_add, p_gone, _names(rows, now)))
            if written is not None:
                result = {**result, rows.groups.wire: cast("Json", written)}
        if n_add or n_gone:
            order = [g.get(rows.declared.key) for g in groups]
            own = self.members(
                (result.get(rows.rows.wire, ABSENT), theirs), (n_add, n_gone, order)
            )
            if own is not None:
                result = {**result, rows.rows.wire: cast("Json", own)}
        return result

    def new_groups(
        self,
        old_groups: Rows,
        result: dict[str, Json],
        pairs: tuple[set[Pair], set[Pair], Rows],
    ) -> tuple[Rows | None, set[Pair]]:
        """New groups listing the rows already on them, and what they start from."""
        p_was, p_now, now = pairs
        declared_ = self.rows.declared
        held = {
            k for g in old_groups if isinstance(k := g.get(declared_.key), int | str)
        }
        n_was = _listed(self.rows, old_groups)
        groups = _rows(result.get(self.rows.groups.wire))
        out: Rows = []
        for group in groups:
            key = group.get(declared_.key)
            if key in held or not isinstance(key, int | str):
                out.append(group)
                continue
            if declared_.members in group:
                n_was.update(p for p in p_was if p[1] == key)
                out.append(group)
                continue
            on: list[Json] = [n for n in _names(self.rows, now) if (n, key) in p_now]
            n_was.update((cast("str", n), key) for n in on)
            out.append({**group, declared_.members: on})
        same = all(a is b for a, b in zip(out, groups, strict=True))
        return (None if same else out), n_was

    def refuse(self, at: Path, name: str, group: Json) -> None:
        reason: Json = {"port": name, "vlan": group, "why": _disagrees(name, group)}
        raise DocumentError(at, "membership_disagrees", reason)

    def groups(
        self, groups: Rows, change: tuple[set[Pair], set[Pair], list[str]]
    ) -> Rows | None:
        added, gone, order = change
        declared_ = self.rows.declared
        out: Rows = []
        for index, group in enumerate(groups):
            key = cast("int | str", group.get(declared_.key))
            members = group.get(declared_.members)
            listed: list[Json] = list(members) if is_list(members) else []
            kept = [m for m in listed if not (isinstance(m, str) and (m, key) in gone)]
            kept.extend(m for m in order if (m, key) in added and m not in kept)
            if set(map(str, kept)) == set(map(str, listed)):
                out.append(group)
                continue
            path = _member_path(self.here, self.rows, groups, index, self.scope)
            if self.stated(path):
                differ = set(map(str, kept)) ^ set(map(str, listed))
                self.refuse(path, min(differ), key)
            out.append({**group, declared_.members: kept})
        return None if all(a is b for a, b in zip(out, groups, strict=True)) else out

    def members(
        self, held: tuple[Value, Value], change: tuple[set[Pair], set[Pair], list[Json]]
    ) -> Rows | None:
        edge, profile = held
        added, gone, order = change
        by, named_by = self.rows.declared.by, self.rows.declared.named_by
        own = [dict(r) for r in _rows(edge)]
        theirs = {n: r for r in _rows(profile) if isinstance(n := r.get(named_by), str)}
        changed = False
        for name in sorted({n for n, _ in (*added, *gone)}):
            at = next((i for i, r in enumerate(own) if r.get(named_by) == name), None)
            row = own[at] if at is not None else theirs.get(name)
            if row is None and not self.known:
                at_port = self.here.path.child(FieldStep(self.rows.rows.wire))
                why: Json = {"why": PROFILE_NEEDED_TO_OVERRIDE}
                raise DocumentError(
                    at_port.child(ItemStep(name)), "profile_needed", why
                )
            if row is None:
                continue
            if _counts(self.rows, row, self.scope) is None:
                if not any(n == name for n, _ in added):
                    continue
                group = min((g for n, g in added if n == name), key=str)
                at_port = self.here.path.child(FieldStep(self.rows.rows.wire))
                reason: Json = {"port": name, "vlan": group, "why": _off(name, group)}
                raise DocumentError(
                    at_port.child(ItemStep(name)), "membership_disagrees", reason
                )
            held_groups = row.get(by)
            listed: list[Json] = list(held_groups) if is_list(held_groups) else []
            kept = [g for g in listed if (name, g) not in gone]
            kept.extend(g for g in order if (name, g) in added and g not in kept)
            if kept == listed:
                continue
            if at is None:
                at_port = item_place(
                    field_place(self.here, self.rows.rows), ItemStep(name)
                )
                taken = cast(
                    "dict[str, Json]", taken_over_row(at_port, row, self.scope)
                )
                own.append(taken)
                at = len(own) - 1
                self.defaulted(
                    _row_path(self.here, self.rows, own, at, self.scope),
                    at_port,
                    row,
                    taken,
                )
            path = _row_path(self.here, self.rows, own, at, self.scope)
            if self.stated(path):
                moved = min((g for n, g in (*added, *gone) if n == name), key=str)
                self.refuse(path, name, moved)
            own[at] = {**own[at], by: kept}
            changed = True
        return own if changed else None

    def defaulted(
        self, path: Path, at: Place, profile: dict[str, Json], taken: dict[str, Json]
    ) -> None:
        """Warn of each field taking the profile port over moves to its Default."""
        stated = frozenset({self.rows.declared.by})
        names = layers.defaulted_fields(at, profile, taken, stated, self.scope)
        if names:
            self.notes.append(
                Note(path, "default_replaces_profile", names, DEFAULT_REPLACES_PROFILE)
            )
