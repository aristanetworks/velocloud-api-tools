"""Join an observed population to its stored facts and reference occurrences."""

from pyvelo.config.compiler import read_registry
from pyvelo.config.compiler.envelopes import Reading, assigned
from pyvelo.config.compiler.graph import Graph, Observations
from pyvelo.config.compiler.keys import External, Facet, Field, Layer, Slot
from pyvelo.config.compiler.queries import inventory_needs, module_need
from pyvelo.config.compiler.read_contract import InventoryRow, ReadFeature
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import EdgeId, ProfileId
from pyvelo.core.json import whole


def _inventory(
    reading: Reading,
    view: ResolverView,
    obs: Observations,
    features: tuple[ReadFeature, ...],
    selected: frozenset[EdgeId] | None,
) -> frozenset[External]:
    listed: set[External] = set()
    readers = {
        reader.population: reader
        for feature in features
        for reader in feature.inventory
    }
    scope = reading.scope
    for listing in reading.inventory.listings:
        read = listing.coverage
        if scope and not scope.needs(read.need):
            continue
        reader = readers.get(read.need.population)
        for row in listing.rows:
            number = whole(row.get("id"))
            if number is None:
                obs.hold("invalid_observation")
                continue
            if reader is None:
                continue
            owner = External(view.tenant, reader.lookup(view, number))
            if scope and (
                (
                    read.need.population == "profiles"
                    and ProfileId(number) != scope.profile
                )
                or (
                    read.need.population == "edges"
                    and selected is not None
                    and EdgeId(number) not in selected
                )
            ):
                listed.add(owner)
                continue
            evidence = obs.witness(read, number, ())
            if reader.read:
                reader.read(obs, InventoryRow(view, owner, read, number, row))
            layer = reader.layer
            obs.record(
                Slot(owner, layer, (), Facet.EXISTS), Known(value=True), evidence
            )
            obs.record(
                Slot(owner, layer, (Field("name"),), Facet.VALUE),
                Known(owner.resolver_identity.name),
                evidence,
            )

    return frozenset(listed)


def decode(reading: Reading, identities: ResolverView) -> Graph:
    """Read unmanaged consumers without requiring a public-model import."""
    tenant = reading.inventory.tenant
    if (
        tenant != identities.tenant
        or identities.inventory_revision != reading.inventory.revision
    ):
        raise ValueError("Wrong resolver inventory")
    reading = reading.restrict(reading.scope)
    obs = Observations(reading.revision, reading.capabilities.release)
    obs.issues.extend(reading.issues)
    features = read_registry.read_features()
    scope = reading.scope
    edges = assigned(reading.inventory.rows("edges"), scope) if scope else None
    listed = _inventory(reading, identities, obs, features, edges)
    for edge, limit in reading.group_limits:
        slot = Slot(edge, Layer.LOCAL, (Field("group_limit"),), Facet.VALUE)
        if (
            edge.tenant != tenant
            or slot in obs.facts
            or type(limit) is not int
            or limit < 0
        ):
            obs.hold("unknown_group_limit")
        else:
            obs.facts[slot] = Known(limit)
    readers = (
        *(f.module for f in features if f.module is not None),
        *(f.scan for f in features if f.scan is not None),
    )
    scanned = {family for f in features if f.scan is not None for family in f.families}
    for module in reading.modules:
        if isinstance(module.owner, ProfileId):
            owner = External(tenant, identities.profiles.lookup_key(module.owner))
            layer = Layer.PROFILE
        else:
            owner = External(tenant, identities.edges.lookup_key(module.owner))
            layer = Layer.LOCAL
        for read in readers:
            read(obs, identities, owner, layer, module)
    sources = (
        *(n for n in inventory_needs(tenant) if not scope or scope.needs(n)),
        *(
            module_need(tenant, ProfileId(p.id))
            for p in identities.profiles.identities()
            if not scope or ProfileId(p.id) == scope.profile
        ),
        *(
            module_need(tenant, EdgeId(e.id))
            for e in identities.edges.identities()
            if edges is None or EdgeId(e.id) in edges
        ),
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
        scope=scope,
        listed_only=listed,
        group_witnesses=reading.group_witnesses,
        proof_identities=tuple(
            reader.identity
            for feature in features
            for reader in feature.inventory
            if reader.proof_families and reader.proof_families <= scanned
        ),
    )
