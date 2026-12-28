"""What a run writes, and what the VCO holds once it has.

Starts from what the VCO holds, not from the files: a difference that the run leaves in
place stays. A module that the run cannot write stays as stored.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import NamedTuple, Self, final

from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.bindings.helpers import as_object, named_row, rows_at, stored_models
from pyvelo.manage.bindings.interfaces_put import SWITCHED
from pyvelo.manage.bindings.switched_rows import is_access_row
from pyvelo.manage.compare import FieldChange, FieldOutcome, same_at
from pyvelo.manage.flatten import FieldPath, Flat, flatten, starts_with
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.profile import SWITCHED_MODES
from pyvelo.manage.plan import Plan, applied_changes
from pyvelo.manage.read import Observation, Seen, observed_flat
from pyvelo.manage.snapshot import ProfileWire, Snapshot
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import binding_field, holding, holding_field, written_changes
from pyvelo.wire.families import ports

type Leaves = Mapping[FieldPath, Json]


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

    def mode(self, row: PortRow) -> Json:
        """The mode of *row*'s port after the run, or None if the run removes it."""
        if not self._changes_ports(row.family):
            return "routed" if row.enabled else "disabled"
        return self._written_mode(row.family, row.port)

    def is_switched(self, family: str, port: str) -> bool:
        """Whether *port* of *family* is stored as switched after the run.

        Disabling a port keeps how it is stored.
        """
        written = self._changes_ports(family)
        if written and (mode := self._written_mode(family, port)) != "disabled":
            return mode in SWITCHED_MODES
        if self.wire is None:
            return any(p.name == port and p.mode == "SWITCHED" for p in ports(family))
        block = stored_models(self.wire).get(family)
        return named_row(rows_at(block, *SWITCHED), port) is not None

    def is_access(self, family: str, port: str) -> bool:
        """Whether *port* of *family* is an enabled access port after the run."""
        if self._changes_ports(family):
            return self._written_mode(family, port) == "access"
        block = {} if self.wire is None else stored_models(self.wire).get(family)
        return is_access_row(named_row(rows_at(block, *SWITCHED), port))

    def vlans(self) -> dict[str, int] | None:
        """Each VLAN's ID by name after the run; None if it leaves them as stored."""
        if self.device_settings_held:
            return None
        found: dict[str, int] = {}
        for path, value in self.after.items():
            match path, value:
                case ("vlans", name, "vlan_id"), int(vlan_id):
                    found[name] = vlan_id
                case _:
                    pass
        return found

    def _written_mode(self, family: str, port: str) -> Json:
        """The mode the run's settings give *port*, or None without the port."""
        leaf = self.after.get(("models", family, "interfaces", port))
        return as_object(leaf).get("mode")

    def _changes_ports(self, family: str) -> bool:
        """Whether the ports of *family* are read and written, not left as stored."""
        leaves = () if self.device_settings_held else (*self.before, *self.after)
        return any(starts_with(path, ("models", family)) for path in leaves)


def _stored(reading: Observation | None) -> Flat:
    return Flat({}, frozenset()) if reading is None else observed_flat(reading)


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
        writes_whole: bool = False,
    ) -> None:
        """The view after *changes*, none of them held, are written over *seen*.

        With *writes_whole*, each module that is not held counts as written, changed
        or not.
        """
        self._snapshot = snapshot
        self._seen = seen
        self._changes = changes
        self._moved = moved
        self._writes_whole = writes_whole
        self._settings: dict[ResourceKey, Flat] = {}
        self._profiles: dict[str, ProfileAfter] = {}

    @classmethod
    def of_plan(cls, plan: Plan, snapshot: Snapshot, seen: Seen) -> Self:
        """The view after a run of *plan*."""
        written = {
            found.key: written_changes(
                found, seen[found.key].held if found.key in seen else {}
            )
            for found in plan.resources
        }
        moved = frozenset(
            key.name
            for key, changes in applied_changes(plan).items()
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
            reading = seen.get(key)
            held = {} if reading is None else reading.held
            wanted, stored = flatten(profile).leaves, _stored(reading)
            written[key] = tuple(
                change
                for change in _differences(wanted, stored.leaves)
                if holding_field("Profile", change.path, held) is None
            )
            settings[key] = _in_order(with_changes(stored, written[key]), wanted)
        view = cls(snapshot, seen, written, frozenset(), writes_whole=True)
        # In the order of the documents, which is the order of a draft's refusals.
        view._settings.update(settings)
        return view

    def changes(self, key: ResourceKey) -> tuple[FieldChange, ...]:
        """The changes of *key* that the run writes; none whose module it holds."""
        return self._changes.get(key, ())

    def settings(self, key: ResourceKey) -> Flat:
        """What the VCO holds of *key*, with those changes made."""
        if key not in self._settings:
            stored = _stored(self._seen.get(key))
            self._settings[key] = with_changes(stored, self.changes(key))
        return self._settings[key]

    def profile(self, name: str) -> ProfileAfter:
        """The profile *name* before and after the run."""
        if name not in self._profiles:
            key = ResourceKey("Profile", name)
            reading = self._seen.get(key)
            held = {} if reading is None else reading.held
            self._profiles[name] = ProfileAfter(
                self._snapshot.profiles.get(name),
                _stored(reading).leaves,
                self.settings(key).leaves,
                device_settings_held=holding("Profile", held, "deviceSettings")
                is not None,
                rules_held=holding("Profile", held, "QOS") is not None,
            )
        return self._profiles[name]

    def moves(self, edge: str) -> bool:
        """Whether the plan puts *edge* on another profile, held or not."""
        return edge in self._moved

    def writes(self, key: ResourceKey, path: FieldPath) -> bool:
        """Whether the run writes the field of *key* that *path* is read with."""
        if self._writes_whole:
            held = self._seen[key].held if key in self._seen else {}
            return holding_field(key.kind, path, held) is None
        field = binding_field(path)
        return any(binding_field(c.path) == field for c in self.changes(key))
