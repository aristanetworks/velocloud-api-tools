"""Join an observed population to its stored facts and reference occurrences."""

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.resources_get import (
    address_group_domains,
    address_group_prefixes,
)
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.features.firewall import PolicyReader
from pyvelo.config.compiler.features.lan import LanReader
from pyvelo.config.compiler.graph import Graph, Observations, Relation
from pyvelo.config.compiler.issues import EvidenceId
from pyvelo.config.compiler.keys import External, Facet, Field, Layer, Slot
from pyvelo.config.compiler.queries import inventory_needs, module_need
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.config.compiler.values import Known, Unknown
from pyvelo.core.identity import (
    AddressGroupId,
    EdgeId,
    ProfileId,
    ResolutionError,
    SegmentObjectId,
    ServiceGroupId,
)
from pyvelo.core.json import dig, whole


def _assignment(
    obs: Observations,
    view: ResolverView,
    owner: External,
    parent: int | None,
    location: EvidenceId,
) -> None:
    slot = Slot(owner, Layer.LOCAL, (Field("profile"),), Facet.REFERENCE)
    if parent is not None:
        try:
            profile = External(view.tenant, view.profiles.lookup_key(ProfileId(parent)))
        except ResolutionError:
            obs.hold("unresolved_reference", location)
        else:
            obs.record(slot, Known(profile), location)
            obs.relations.append(
                Relation(slot, "assignment", profile, (location,), "active")
            )
            return
    obs.record(slot, Unknown("missing profile"), location)


def _inventory(reading: Reading, view: ResolverView, obs: Observations) -> None:
    tenant = view.tenant
    for listing in reading.inventory.listings:
        read = listing.coverage
        for row in listing.rows:
            number = whole(row.get("id"))
            if number is None:
                obs.hold("invalid_observation")
                continue
            evidence = obs.witness(read, number, ())
            layer = Layer.ENTERPRISE
            owner: External
            match read.need.population:
                case "address_groups":
                    owner = External(
                        tenant, view.address_groups.lookup_key(AddressGroupId(number))
                    )
                    for symbol, value in (
                        (Field("addresses"), address_group_prefixes(row)),
                        (Field("domains"), address_group_domains(row)),
                    ):
                        obs.record(
                            Slot(owner, layer, (symbol,), Facet.MEMBER),
                            Unknown("unsupported entries")
                            if isinstance(value, Unrepresentable)
                            else Known(frozenset(value)),
                            obs.witness(read, number, ("data",)),
                        )
                case "service_groups":
                    owner = External(
                        tenant, view.service_groups.lookup_key(ServiceGroupId(number))
                    )
                case "segments":
                    owner = External(
                        tenant, view.segments.lookup_key(SegmentObjectId(number))
                    )
                case "profiles":
                    owner = External(
                        tenant, view.profiles.lookup_key(ProfileId(number))
                    )
                    layer = Layer.PROFILE
                case "edges":
                    identity = view.edges.lookup_key(EdgeId(number))
                    owner = External(tenant, identity)
                    obs.record(
                        Slot(owner, Layer.LOCAL, (Field("family"),), Facet.VALUE),
                        Known(identity.device_family)
                        if identity.device_family
                        else Unknown("unknown family"),
                        obs.witness(read, number, ("modelNumber",)),
                    )
                    layer = Layer.LOCAL
                    _assignment(
                        obs,
                        view,
                        owner,
                        whole(dig(row, "configuration", "enterprise", "id")),
                        obs.witness(
                            read, number, ("configuration", "enterprise", "id")
                        ),
                    )
                case _:
                    continue
            obs.record(
                Slot(owner, layer, (), Facet.EXISTS), Known(value=True), evidence
            )
            obs.record(
                Slot(owner, layer, (Field("name"),), Facet.VALUE),
                Known(owner.resolver_identity.name),
                evidence,
            )


def decode(reading: Reading, identities: ResolverView) -> Graph:
    """Read unmanaged consumers without requiring a public-model import."""
    tenant = reading.inventory.tenant
    if (
        tenant != identities.tenant
        or identities.inventory_revision != reading.inventory.revision
    ):
        raise ValueError("Wrong resolver inventory")
    obs = Observations(reading.revision, reading.capabilities.release)
    obs.issues.extend(reading.issues)
    _inventory(reading, identities, obs)
    for module in reading.modules:
        if isinstance(module.owner, ProfileId):
            owner = External(tenant, identities.profiles.lookup_key(module.owner))
            layer = Layer.PROFILE
        else:
            owner = External(tenant, identities.edges.lookup_key(module.owner))
            layer = Layer.LOCAL
        name = module.row.get("name")
        if name == "deviceSettings":
            obs.record(
                Slot(owner, layer, (), Facet.MEMBER),
                Known(value=True),
                obs.witness(module.coverage, module.unit.module_id, (), module.unit),
            )
            LanReader(obs, identities, owner, layer, module).read()
        PolicyReader(
            obs,
            identities,
            owner,
            layer,
            module,
            "firewall" if name == "firewall" else "qos" if name == "QOS" else None,
        ).read()
    sources = (
        *inventory_needs(tenant),
        *(
            module_need(tenant, ProfileId(p.id))
            for p in identities.profiles.identities()
        ),
        *(module_need(tenant, EdgeId(e.id)) for e in identities.edges.identities()),
    )
    return Graph(
        tenant,
        reading.revision,
        obs.facts,
        tuple(obs.relations),
        obs.collections,
        reading.coverage,
        obs.derivations,
        tuple(obs.issues),
        obs.evidence,
        sources,
        reading.witnesses,
    )
