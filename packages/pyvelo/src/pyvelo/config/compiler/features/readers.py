"""Inventory, module and projection declarations for the supported features."""

from typing import Final

from pyvelo.client.enums.enterprise import EnterpriseServiceType
from pyvelo.config.bindings.address_group_put import entry_key
from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.resources_get import split_entries
from pyvelo.config.compiler.coverage import Family, Need
from pyvelo.config.compiler.envelopes import Module
from pyvelo.config.compiler.features.firewall import PolicyReader, project_policy
from pyvelo.config.compiler.features.lan import LanReader, project_lan
from pyvelo.config.compiler.graph import Observations, Relation
from pyvelo.config.compiler.keys import External, Facet, Field, Layer, Slot, Tenant
from pyvelo.config.compiler.read_contract import (
    InventoryReader,
    InventoryRow,
    ReadFeature,
)
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.config.compiler.values import Known, Unknown
from pyvelo.core.identity import (
    AddressGroupId,
    AddressGroupIdentity,
    EdgeId,
    EdgeIdentity,
    ProfileId,
    ProfileIdentity,
    ResolutionError,
    SegmentIdentity,
    SegmentObjectId,
    ServiceGroupId,
    ServiceGroupIdentity,
)
from pyvelo.core.json import dig, whole


def _edge(obs: Observations, item: InventoryRow) -> None:
    identity = item.owner.resolver_identity
    if not isinstance(identity, EdgeIdentity):
        raise TypeError("Expected an edge")
    obs.record(
        Slot(item.owner, Layer.LOCAL, (Field("family"),), Facet.VALUE),
        Known(identity.device_family)
        if identity.device_family
        else Unknown("unknown family"),
        obs.witness(item.coverage, item.number, ("modelNumber",)),
    )
    slot = Slot(item.owner, Layer.LOCAL, (Field("profile"),), Facet.REFERENCE)
    path = ("configuration", "enterprise", "id")
    parent = whole(dig(item.row, *path))
    location = obs.witness(item.coverage, item.number, path)
    if parent is not None:
        try:
            profile = External(
                item.view.tenant, item.view.profiles.lookup_key(ProfileId(parent))
            )
        except ResolutionError:
            obs.hold("unresolved_reference", location)
        else:
            obs.record(slot, Known(profile), location)
            obs.relations.append(
                Relation(slot, "assignment", profile, (location,), "active")
            )
            return
    obs.record(slot, Unknown("missing profile"), location)


def _entries(obs: Observations, item: InventoryRow) -> None:
    entries = split_entries(item.row)
    for symbol in (Field("addresses"), Field("domains")):
        value: Known | Unknown = Unknown("unsupported entries")
        if not isinstance(entries, Unrepresentable):
            rows = (
                entries.addresses if symbol == Field("addresses") else entries.domains
            )
            try:
                value = Known(frozenset(entry_key(entry) for entry in rows))
            except PutError:
                value = Unknown("unsupported entries")
        obs.record(
            Slot(item.owner, Layer.ENTERPRISE, (symbol,), Facet.MEMBER),
            value,
            obs.witness(item.coverage, item.number, ("data",)),
        )


def _services(tenant: Tenant) -> tuple[Need, ...]:
    return tuple(
        Need(
            tenant,
            "services",
            parent=kind,
            fields=frozenset({"identity", "configurations"}),
            families=frozenset({"services"}),
            purpose="uses",
        )
        for kind in (
            EnterpriseServiceType.EDGE_HUB,
            EnterpriseServiceType.CLOUD_SECURITY_SERVICE,
        )
    )


def _policy(
    obs: Observations, view: ResolverView, owner: External, layer: Layer, module: Module
) -> None:
    name = module.row.get("name")
    PolicyReader(
        obs,
        view,
        owner,
        layer,
        module,
        "firewall" if name == "firewall" else "qos" if name == "QOS" else None,
    ).read()


def _lan(
    obs: Observations, view: ResolverView, owner: External, layer: Layer, module: Module
) -> None:
    if module.row.get("name") == "deviceSettings":
        obs.record(
            Slot(owner, layer, (), Facet.MEMBER),
            Known(value=True),
            obs.witness(module.coverage, module.unit.module_id, (), module.unit),
        )
        LanReader(obs, view, owner, layer, module).read()


SHARED: Final = ReadFeature(
    inventory=(
        InventoryReader(
            "Profile",
            "profiles",
            Layer.PROFILE,
            ProfileIdentity,
            lambda view, n: view.profiles.lookup_key(ProfileId(n)),
        ),
        InventoryReader(
            "Edge",
            "edges",
            Layer.LOCAL,
            EdgeIdentity,
            lambda view, n: view.edges.lookup_key(EdgeId(n)),
            fields=frozenset({"identity", "assignment", "family"}),
            read=_edge,
        ),
        InventoryReader(
            "Segment",
            "segments",
            Layer.ENTERPRISE,
            SegmentIdentity,
            lambda view, n: view.segments.lookup_key(SegmentObjectId(n)),
        ),
    )
)
_POLICY_FAMILIES: Final[frozenset[Family]] = frozenset({"firewall", "qos"})
GROUPS: Final = ReadFeature(
    inventory=(
        InventoryReader(
            "AddressGroup",
            "address_groups",
            Layer.ENTERPRISE,
            AddressGroupIdentity,
            lambda view, n: view.address_groups.lookup_key(AddressGroupId(n)),
            fields=frozenset({"identity", "entries"}),
            read=_entries,
            proof_families=_POLICY_FAMILIES,
        ),
        InventoryReader(
            None,
            "service_groups",
            Layer.ENTERPRISE,
            ServiceGroupIdentity,
            lambda view, n: view.service_groups.lookup_key(ServiceGroupId(n)),
            fields=frozenset({"identity", "entries"}),
            proof_families=_POLICY_FAMILIES,
        ),
    )
)
FIREWALL: Final = ReadFeature(
    additional=_services,
    families=_POLICY_FAMILIES,
    scan=_policy,
    project=project_policy,
)
LAN: Final = ReadFeature(
    families=frozenset({"lan"}),
    module=_lan,
    project=project_lan,
)
