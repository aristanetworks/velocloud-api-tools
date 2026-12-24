"""The objects a run stops managing: out of its state first, then out of the store.

unmanaged = an object the state holds that `stop_managing` lists; it stays in the VCO.
"""

from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, replace

from pyvelo.manage.compare import RefusalKind
from pyvelo.manage.flatten import FieldPath, Flat, render_path
from pyvelo.manage.guard import guarded
from pyvelo.manage.identity import Found, Located, Renamed, Replaced, locate_all
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import NAME
from pyvelo.manage.plan import resource_order
from pyvelo.manage.read import Seen, observed_flats
from pyvelo.manage.run_renames import referrers_of
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import State
from pyvelo.manage.state_store import Store


class UnfinishedError(ValueError):
    """Objects whose creates have not finished, and what each needs, one per line."""


@dataclass(frozen=True)
class Unmanaged:
    """The objects a run stops managing, and the state it plans on without them."""

    state: State
    referrers: Mapping[ResourceKey, Mapping[ResourceKey, Flat]]
    """Per unmanaged object, the values naming it, with the name the VCO now shows."""

    @property
    def keys(self) -> tuple[ResourceKey, ...]:
        """The unmanaged objects, in order."""
        return tuple(self.referrers)

    def forget_in(self, store: Store) -> None:
        """Forget each unmanaged object in *store*, which then agrees with `state`."""
        for key, values in self.referrers.items():
            store.forget(key, values)


def _unfinished(
    key: ResourceKey,
    *,
    renamed_to: str | None,
    changed: Collection[FieldPath],
    unread: bool,
) -> str:
    """Why *key*'s create refuses the run, and what finishes or deletes the object."""
    outside: list[str] = []
    undo: list[str] = []
    if renamed_to is not None:
        outside.append(f"the VCO shows it as {renamed_to!r}")
        undo.append(f"rename it back to {key.name!r} there")
    if fields := ", ".join(render_path(path) for path in changed if path != NAME):
        outside.append(f"{fields} changed in the VCO")
        undo.append("undo the change there, or put its file back and roll it back")
    if unread and not outside:
        return f"{key.label}: {RefusalKind.UNFINISHED_HELD_DELETE}"
    *others, last = "its create has not finished", *outside
    found = f"{', '.join(others)} and {last}" if others else last
    first = f"{' and '.join(undo)}, then " if undo else ""
    return (
        f"{key.label}: {found}; {first}apply the files that state it, or list it under"
        " retire to delete it"
    )


def _unfinished_problems(
    located: Mapping[ResourceKey, Located], state: State, seen: Seen
) -> Iterator[str]:
    """Why each *located* object with a create left to finish refuses the run."""
    names = {
        key: found.new if isinstance(found, Renamed) else None
        for key, found in located.items()
        if key in state.unfinished - state.claimed
        and isinstance(found, Found | Renamed)
    }
    if not names:
        return
    changed = {g.key: g.paths for g in guarded(state, observed_flats(seen), names)}
    for key, renamed_to in names.items():
        yield _unfinished(
            key,
            renamed_to=renamed_to,
            changed=changed.get(key, ()),
            unread=bool(seen[key].held),
        )


def _claimed_problems(
    documents: Documents, state: State, snapshot: Snapshot
) -> Iterator[str]:
    """Each object claimed by name that the files neither state nor list."""
    listed = documents.target.retire.keys() | documents.target.stop_managing.keys()
    left = {k for k in state.claimed - listed if documents.get(k) is None}
    located = locate_all(left, snapshot, state.ids)
    for key in sorted(left, key=resource_order):
        if isinstance(located[key], Found | Renamed):
            yield f"{key.label}: {RefusalKind.CLAIMED}"


def unmanaged(
    documents: Documents, state: State, snapshot: Snapshot, seen: Seen
) -> Unmanaged:
    """What the run stops managing; a create left unfinished raises `UnfinishedError`.

    One whose object is gone, replaced or claimed by name can be left unfinished.
    """
    listed = documents.target.stop_managing.keys() & state.ids.keys()
    keys = sorted(listed, key=resource_order)
    located = locate_all(keys, snapshot, state.ids)
    if problems := (
        *_unfinished_problems(located, state, seen),
        *_claimed_problems(documents, state, snapshot),
    ):
        raise UnfinishedError("\n".join(problems))
    rest = state.without(listed)
    shown = {
        key: ResourceKey(key.kind, found.new)
        for key, found in located.items()
        if isinstance(found, Renamed | Replaced) and found.new is not None
    }
    referrers = referrers_of(rest.previous, shown)
    return Unmanaged(
        replace(rest, previous={**rest.previous, **referrers.values}),
        {
            key: {k: referrers.values[k] for k in referrers.keys.get(key, ())}
            for key in keys
        },
    )
