"""A configuration as read: its units' stored JSON, facts, and documents applied."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Literal

from pyvelo.client.engine_save import Loaded
from pyvelo.client.plan_send import ModuleTarget
from pyvelo.config.resolver import ResolverRegistry
from pyvelo.engine.configuration import Unit, edge_profile
from pyvelo.engine.facts import Facts
from pyvelo.engine.json import Absent, Json
from pyvelo.engine.requires import StoredRows
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.schema import MODULE_ROOTS
from pyvelo.engine.secrets import HeldSecrets
from pyvelo.engine.views import view

_NO_DOCUMENTS: Mapping[str, tuple[Json, ...]] = MappingProxyType({})


@dataclass(frozen=True)
class ConfigState:
    """One read of an edge's or a profile's configuration, and the documents applied."""

    target: ModuleTarget
    units: Mapping[str, Unit]
    profile_units: Mapping[str, Unit] | None
    facts: Facts
    configuration_id: int
    names: ResolverRegistry
    roles: Mapping[RoleKey, Json] | None = None
    documents: Mapping[str, tuple[Json, ...]] = _NO_DOCUMENTS
    secrets: HeldSecrets = field(default_factory=HeldSecrets)
    objects: StoredRows | None = None

    @classmethod
    def of(cls, loaded: Loaded, secrets: HeldSecrets | None = None) -> "ConfigState":
        """The state of one read, with no document applied."""
        return cls(
            loaded.target,
            loaded.units,
            loaded.profile_units,
            loaded.facts,
            loaded.configuration_id,
            loaded.names,
            loaded.roles,
            secrets=HeldSecrets() if secrets is None else secrets,
            objects=loaded.objects,
        )

    @property
    def layer(self) -> Literal["edge", "profile"]:
        """The layer the configuration is: an edge's own or a profile."""
        return "edge" if self.target.edge_id is not None else "profile"

    @property
    def loaded(self) -> Loaded:
        """What the state's read gives a plan."""
        return Loaded(
            self.target,
            self.configuration_id,
            self.units,
            self.profile_units,
            self.facts,
            self.names,
            self.roles,
            objects=self.objects,
        )

    def with_loaded(self, loaded: Loaded) -> "ConfigState":
        """The state with the facts, roles and objects a later read added."""
        return replace(
            self, facts=loaded.facts, roles=loaded.roles, objects=loaded.objects
        )

    def view(self, module: str) -> object:
        """A read-only typed view of the stored *module*."""
        unit = self.units.get(module)
        if unit is None or module not in MODULE_ROOTS:
            raise LookupError(f"the configuration has no {module} module")
        held = None if self.profile_units is None else self.profile_units.get(module)
        model = self.facts.models.get(self.configuration_id)
        profile = None if held is None else edge_profile(module, held.raw, model)
        return view(
            MODULE_ROOTS[module],
            unit.raw,
            layer=self.layer,
            profile=None if isinstance(profile, Absent) else profile,
        )

    def with_document(self, module: str, document: Json) -> "ConfigState":
        """The state with *document* applied to *module* after its earlier documents."""
        held = self.documents.get(module, ())
        return replace(self, documents={**self.documents, module: (*held, document)})

    def without_document(self, module: str) -> "ConfigState":
        """The state with no document applied to *module*."""
        kept = {name: held for name, held in self.documents.items() if name != module}
        return replace(self, documents=kept)
