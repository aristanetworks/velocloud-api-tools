"""What a run writes, and what the VCO holds once it has.

Starts from what the VCO holds, not from the files: a difference that the run leaves in
place stays. A module that the run cannot write stays as stored.
"""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final, NamedTuple, Self, final

from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.bindings.base import Source
from pyvelo.manage.bindings.helpers import as_object, named_row, rows_at, stored_models
from pyvelo.manage.bindings.interfaces_put import SWITCHED
from pyvelo.manage.bindings.switched_rows import is_access_row
from pyvelo.manage.compare import FieldChange, FieldOutcome, same_at
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    Leaves,
    entry_of,
    flatten,
    starts_with,
)
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.edge_overrides import LAGS, PORTS_TAKEN_OVER, members_at
from pyvelo.manage.model.profile import ROUTED_MODES, SWITCHED_MODES
from pyvelo.manage.model.vlan import VlanName
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import Seen, held_in, observed_flat
from pyvelo.manage.schedule_cascade import kept_with_others
from pyvelo.manage.snapshot import ProfileWire, Snapshot
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import (
    binding_field,
    holding,
    holding_field,
    source_of,
    written_changes,
)
from pyvelo.wire.families import ports

_VLANS: Final[FieldPath] = ("vlans",)


def members_in(paths: Iterable[FieldPath]) -> dict[str, FieldPath]:
    """The ports that *paths* state as members of a LAG, each with its path."""
    return {
        path[-1]: path
        for path in paths
        if (lag := entry_of(path, LAGS)) and path[:-1] == members_at(lag)
    }


def ports_overridden(paths: Iterable[FieldPath]) -> dict[str, FieldPath]:
    """The ports that *paths* take over, each with where: LAGs and members too."""
    paths = tuple(paths)
    return members_in(paths) | {
        port: (*at, port)
        for path in paths
        for at in PORTS_TAKEN_OVER
        if (port := entry_of(path, at)) is not None
    }


def vlan_names_at(vlans: FieldPath, leaves: Leaves) -> dict[int, VlanName]:
    """The name and segment of each VLAN of the map at *vlans*, by VLAN ID."""
    found: dict[int, VlanName] = {}
    for path, name in leaves.items():
        *at, field = path
        if field == "name" and path[:-2] == vlans and isinstance(name, str):
            segment = leaves.get((*at, "segment"))
            if isinstance(segment, str):
                found[int(at[-1])] = VlanName(name, segment)
    return found


class PortRow(NamedTuple):
    """A port that the profile stores as routed in *family*, and its subinterfaces."""

    family: str
    port: str
    enabled: bool
    stored: tuple[int, ...]
    usable: frozenset[int]

    @property
    def path(self) -> FieldPath:
        """The path of the port's setting in the profile."""
        return ("models", self.family, "interfaces", self.port)


@dataclass(frozen=True)
class ProfileAfter:
    """A profile's settings in the VCO, before and after a run writes its changes."""

    wire: ProfileWire | None
    """The profile as stored; None for one the run creates."""
    before: Leaves
    after: Leaves
    device_settings_held: bool
    """Whether the run leaves the device settings as stored: the ports and VLANs."""
    rules_held: bool
    """Whether the run leaves the business policy as stored."""

    def is_routed(self, row: PortRow) -> bool:
        """Whether *row*'s port is an enabled routed port after the run."""
        if not self._decides(row.family, row.port):
            return row.enabled
        return self._written_mode(row.family, row.port) in ROUTED_MODES

    def is_removed(self, row: PortRow) -> bool:
        """Whether the run removes the settings of *row*'s port."""
        return self._decides(row.family, row.port) and not self._written(
            row.family, row.port
        )

    def makes_switched(self, row: PortRow) -> bool:
        """Whether the run writes *row*'s port as a switched port."""
        return (
            self._decides(row.family, row.port)
            and self._written_mode(row.family, row.port) in SWITCHED_MODES
        )

    def is_switched(self, family: str, port: str) -> bool:
        """Whether *port* of *family* is stored as switched after the run.

        Disabling a port keeps how it is stored.
        """
        written = self._decides(family, port)
        if written and (mode := self._written_mode(family, port)) != "disabled":
            return mode in SWITCHED_MODES
        if self.wire is None:
            return any(p.name == port and p.mode == "SWITCHED" for p in ports(family))
        block = stored_models(self.wire).get(family)
        return named_row(rows_at(block, *SWITCHED), port) is not None

    def is_access(self, family: str, port: str) -> bool:
        """Whether *port* of *family* is an enabled access port after the run."""
        if self._decides(family, port):
            return self._written_mode(family, port) == "access"
        block = {} if self.wire is None else stored_models(self.wire).get(family)
        return is_access_row(named_row(rows_at(block, *SWITCHED), port))

    def stored_vlans(self) -> dict[int, VlanName]:
        """Each VLAN's name and segment by ID before the run, as far as it is read."""
        return vlan_names_at(_VLANS, self.before)

    def vlans(self) -> dict[int, VlanName] | None:
        """Each VLAN's name and segment by ID after the run; None if left as stored."""
        if self.device_settings_held:
            return None
        return vlan_names_at(_VLANS, self.after)

    def _written_mode(self, family: str, port: str) -> Json:
        """The mode the run's settings give *port*, or None without the port."""
        return self._written(family, port).get("mode")

    def _written(self, family: str, port: str) -> dict[str, Json]:
        """What the run's settings state for *port*; empty without the port."""
        return as_object(self.after.get(("models", family, "interfaces", port)))

    def _decides(self, family: str, port: str) -> bool:
        """Whether the run's settings decide *port*, and not what is stored.

        A family the run keeps leaves a port that no file names as stored.
        """
        at: FieldPath = ("models", family)
        if self.device_settings_held:
            return False
        if any(starts_with(path, at) for path in self.after):
            return port in lan_ports(family)
        return any(starts_with(path, at) for path in self.before)


def _differences(wanted: Leaves, stored: Leaves) -> Iterator[FieldChange]:
    """Each leaf of *wanted* or *stored* that is not the same in both."""
    for path in dict.fromkeys((*wanted, *stored)):
        if not same_at(path, wanted, stored):
            now = stored.get(path, ABSENT)
            new = wanted.get(path, ABSENT)
            yield FieldChange(path, FieldOutcome.APPLY, now, new, now)


def _in_order(flat: Flat, first: Leaves) -> Flat:
    """*flat* with the leaves of *first* first, in their order."""
    paths = dict.fromkeys((*first, *flat.leaves))
    return Flat({p: flat.leaves[p] for p in paths if p in flat.leaves}, flat.fixed)


@final
class AfterRun:
    """What the VCO holds once a run has written the changes it can."""

    def __init__(
        self,
        snapshot: Snapshot,
        seen: Seen,
        changes: Mapping[ResourceKey, tuple[FieldChange, ...]],
        moved: frozenset[str],
        *,
        written_whole: Mapping[ResourceKey, Flat] | None = None,
    ) -> None:
        """The view after *changes*, none of them held, are written over *seen*.

        *written_whole* holds the settings after a run that writes each module that is
        not held, changed or not; their order is the order of refusals.
        """
        self._snapshot = snapshot
        self._seen = seen
        self._changes = changes
        self._moved = moved
        self._writes_whole = written_whole is not None
        self._settings = dict(written_whole or {})
        self._profiles: dict[str, ProfileAfter] = {}

    @classmethod
    def of_plan(
        cls, plan: Plan, documents: Documents, snapshot: Snapshot, seen: Seen
    ) -> Self:
        """The view after a run of *plan*, which was made from *documents*."""
        compared = {found.key: found for found in plan.resources}
        kept = {
            key: {hold.change.path for hold in holds}
            for key, holds in kept_with_others(
                compared, dict(documents.resources()), seen
            ).items()
        }
        written = {
            key: tuple(
                change
                for change in written_changes(found, held_in(seen, key))
                if change.path not in kept.get(key, ())
            )
            for key, found in compared.items()
        }
        moved = frozenset(
            key.name
            for key, changes in written.items()
            if key.kind == "Edge" and any(c.path == ("profile",) for c in changes)
        )
        return cls(snapshot, seen, written, moved)

    @classmethod
    def of_documents(cls, documents: Documents, snapshot: Snapshot, seen: Seen) -> Self:
        """The view after a run that gives each profile the values of *documents*."""
        written: dict[ResourceKey, tuple[FieldChange, ...]] = {}
        settings: dict[ResourceKey, Flat] = {}
        for name, profile in documents.profiles.items():
            key = ResourceKey("Profile", name)
            held = held_in(seen, key)
            wanted, stored = flatten(profile).leaves, observed_flat(seen.get(key))
            written[key] = tuple(
                change
                for change in _differences(wanted, stored.leaves)
                if holding_field("Profile", change.path, held) is None
            )
            settings[key] = _in_order(with_changes(stored, written[key]), wanted)
        return cls(snapshot, seen, written, frozenset(), written_whole=settings)

    def changes(self, key: ResourceKey) -> tuple[FieldChange, ...]:
        """The changes of *key* that the run writes; none whose module it holds."""
        return self._changes.get(key, ())

    def changes_in(self, key: ResourceKey, source: Source) -> tuple[FieldChange, ...]:
        """The changes of *key* that the run writes to *source*."""
        return tuple(
            change
            for change in self.changes(key)
            if source_of(key.kind, binding_field(change.path)) == source
        )

    def changed_port_overrides(self, edge: ResourceKey) -> dict[str, FieldPath]:
        """The ports of *edge* whose override the run states, changes or removes.

        Each with where the override lies.
        """
        return ports_overridden(change.path for change in self.changes(edge))

    def settings(self, key: ResourceKey) -> Flat:
        """What the VCO holds of *key*, with those changes made."""
        if key not in self._settings:
            stored = observed_flat(self._seen.get(key))
            self._settings[key] = with_changes(stored, self.changes(key))
        return self._settings[key]

    def profile(self, name: str) -> ProfileAfter:
        """The profile *name* before and after the run."""
        if name not in self._profiles:
            key = ResourceKey("Profile", name)
            held = held_in(self._seen, key)
            self._profiles[name] = ProfileAfter(
                self._snapshot.profiles.get(name),
                observed_flat(self._seen.get(key)).leaves,
                self.settings(key).leaves,
                device_settings_held=holding("Profile", held, "deviceSettings")
                is not None,
                rules_held=holding("Profile", held, "QOS") is not None,
            )
        return self._profiles[name]

    def moves(self, edge: str) -> bool:
        """Whether the run puts *edge* on another profile."""
        return edge in self._moved

    def writes(self, key: ResourceKey, path: FieldPath) -> bool:
        """Whether the run writes the field of *key* that *path* is read with."""
        if self._writes_whole:
            held = held_in(self._seen, key)
            return holding_field(key.kind, path, held) is None
        field = binding_field(path)
        return any(binding_field(c.path) == field for c in self.changes(key))
