"""Compose the supported authoring, observation and mutation contracts once."""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, get_args

from pyvelo.config.compiler.actions import AuxiliaryOperation, Bind, Operation
from pyvelo.config.compiler.claims import Claim, Contains, Equals, negative
from pyvelo.config.compiler.features import firewall, groups, inputs, lan, readers
from pyvelo.config.compiler.features.expansion import Input
from pyvelo.config.compiler.features.inputs import (
    Authority,
    Ensure,
    Part,
    Selector,
    TargetPart,
)
from pyvelo.config.compiler.features.producers import (
    FIREWALL_SAVES,
    GROUP_SAVES,
    Producer,
    conditions,
)
from pyvelo.config.compiler.graph import Graph, Relation
from pyvelo.config.compiler.issues import Issue
from pyvelo.config.compiler.keys import (
    DocumentKind,
    Entity,
    External,
    Field,
    Key,
    Kind,
    Member,
    Path,
    ResourceKind,
    Slot,
    Subject,
)
from pyvelo.config.compiler.loss_contract import LossFeature
from pyvelo.config.compiler.operations import Publication
from pyvelo.config.compiler.publish.contract import Publisher
from pyvelo.config.compiler.read_contract import ReadFeature
from pyvelo.config.compiler.source import SourceDoc
from pyvelo.config.compiler.values import Absent, Fact
from pyvelo.core.identity import ProfileIdentity, SegmentIdentity
from pyvelo.core.json import Json

__all__ = [
    "FEATURES",
    "SCHEMA_REVISION",
    "SHARED",
    "Authority",
    "Ensure",
    "Feature",
    "OrderedCollection",
    "Part",
    "Registry",
    "Selector",
    "TargetPart",
    "complete_contract",
    "conditions",
    "editor_schema",
    "lacks_identity",
    "parse_part",
    "path_key",
    "referenced_key",
    "stored_member",
]


@dataclass(frozen=True, slots=True)
class OrderedCollection:
    """One interpreter for the membership and order of a stored collection."""

    accepts: Callable[[Slot], bool]
    valid_names: Callable[[Mapping[Slot, Fact], tuple[Slot, ...]], bool]
    valid_new: Callable[[Mapping[Slot, Fact], Slot], bool]


@dataclass(frozen=True, slots=True)
class Feature:
    """Own a resource's inputs, readers, constraints and supported saves."""

    kind: ResourceKind
    model: type[inputs.Resource]
    read: ReadFeature
    producers: tuple[Producer, ...] = ()
    outputs: Callable[[Entity], tuple[Bind, ...]] | None = None
    initialize: Callable[[dict[Slot, Fact], tuple[Entity, ...]], None] | None = None
    normalize: (
        Callable[
            [
                Graph,
                dict[Slot, Fact],
                tuple[Slot, ...],
                Mapping[External, Entity],
                Absent,
            ],
            None,
        ]
        | None
    ) = None
    ordered: OrderedCollection | None = None
    relations: (
        Callable[
            [Graph, dict[Slot, Fact], frozenset[Slot], Absent], tuple[Relation, ...]
        ]
        | None
    ) = None
    constructor: Callable[[Graph, Entity], bool] | None = None
    validate: Callable[[Graph, frozenset[Subject]], tuple[Issue, ...]] | None = None
    capacity: Callable[[Graph, Graph, frozenset[Subject]], tuple[Issue, ...]] | None = (
        None
    )
    loss: LossFeature | None = None
    keyed_by: tuple[Field, Kind] | None = None
    needs_continuity: bool = False


def _check_inventory(entries: tuple[Feature, ...]) -> None:
    inventory = tuple(
        item
        for read in (readers.SHARED, *(feature.read for feature in entries))
        for item in read.inventory
    )
    if len({item.population for item in inventory}) != len(inventory):
        raise ValueError("Duplicate inventory population")
    kinds = [item.kind for item in inventory if item.kind is not None]
    if len(set(kinds)) != len(kinds):
        raise ValueError("Duplicate inventory kind")


def _check_losses(entries: tuple[Feature, ...]) -> None:
    selectors = [
        (feature.loss.collection, name)
        for feature in entries
        if feature.loss is not None
        for name in feature.loss.fields
    ]
    if len(set(selectors)) != len(selectors):
        raise ValueError("Duplicate loss ownership")


@dataclass(frozen=True, slots=True)
class Registry:
    """Indexed declarations, immutable after checking each ownership boundary."""

    entries: tuple[Feature, ...]
    by_kind: Mapping[Kind, Feature] = field(init=False)
    producers: Mapping[Publication, tuple[ResourceKind, Producer]] = field(init=False)

    def __post_init__(self) -> None:
        """Reject competing interpreters before admitting any changes."""
        features: dict[Kind, Feature] = {}
        producers: dict[Publication, tuple[ResourceKind, Producer]] = {}
        for feature in self.entries:
            if feature.kind in features:
                raise ValueError("Duplicate slot ownership")
            if get_args(feature.model.model_fields["kind"].annotation) != (
                feature.kind,
            ):
                raise ValueError("Wrong document kind")
            features[feature.kind] = feature
            for producer in feature.producers:
                if producer.variant not in get_args(Publication.__value__):
                    raise ValueError("Unsupported publication variant")
                if producer.verify is None:
                    raise ValueError("A supported variant requires a verifier")
                if producer.variant in producers:
                    raise ValueError("Duplicate publication ownership")
                producers[producer.variant] = feature.kind, producer
        _check_inventory(self.entries)
        _check_losses(self.entries)
        object.__setattr__(self, "by_kind", MappingProxyType(features))
        object.__setattr__(self, "producers", MappingProxyType(producers))

    def publisher(self, operation: Operation) -> Publisher:
        """Use only the owning feature's physical editor and verifier."""
        if operation.variant == "wait" or isinstance(
            operation.variant, AuxiliaryOperation
        ):
            raise ValueError("Unsupported operation")
        registered = self.producers.get(operation.variant)
        if registered is None or registered[0] != operation.entity.key.kind:
            raise ValueError("Unknown publication")
        return registered[1].publisher

    def __iter__(self) -> Iterator[Feature]:
        """Preserve the declared reader and projection order."""
        return iter(self.entries)

    def ordered(self, slot: Slot) -> OrderedCollection | None:
        """An ordered child must belong to the feature that owns its resource."""
        if (
            isinstance(slot.owner, Entity)
            and (feature := self.by_kind.get(slot.owner.key.kind))
            and feature.ordered
            and feature.ordered.accepts(slot)
        ):
            return feature.ordered
        return None


FEATURES: Final = Registry(
    (
        Feature(
            "AddressGroup",
            inputs.GroupPart,
            readers.GROUPS,
            GROUP_SAVES,
            outputs=groups.identity_outputs,
            initialize=groups.group_evidence,
            constructor=groups.group_valid,
            capacity=groups.check_capacity,
        ),
        Feature(
            "Profile",
            inputs.ProfilePart,
            readers.FIREWALL,
            FIREWALL_SAVES,
            normalize=firewall.policy_evidence,
            ordered=OrderedCollection(
                firewall.rule_collection,
                firewall.rule_names_valid,
                firewall.new_rule_valid,
            ),
            relations=firewall.rule_relations,
            validate=firewall.validate_policy,
            keyed_by=(Field("segments"), "Segment"),
            needs_continuity=True,
        ),
        Feature("Edge", inputs.EdgePart, readers.LAN, loss=lan.LOSSES),
    )
)
SHARED: Final = readers.SHARED


def path_key(kind: Kind, path: Path) -> Key | None:
    """A keyed collection can depend on another resource even on removal."""
    feature = FEATURES.by_kind.get(kind)
    match path:
        case (Field() as symbol, Member(key), *_) if (
            feature and feature.keyed_by and symbol == feature.keyed_by[0]
        ):
            return Key(feature.keyed_by[1], key)
        case _:
            return None


def referenced_key(claim: Claim) -> Key | None:
    """Include inventory keys required by purely negative contributions."""
    match claim.predicate:
        case Equals(Key() as key) | Contains(Key() as key):
            return key
        case _:
            return (
                path_key(claim.address.owner.kind, claim.address.path)
                if negative(claim.predicate)
                else None
            )


def stored_member(subject: External) -> Member | None:
    """Resolve an authored collection key to the observed child identity."""
    identity = subject.resolver_identity
    return (
        Member(str(identity.logical_id))
        if isinstance(identity, SegmentIdentity)
        else None
    )


def lacks_identity(subject: External) -> bool:
    """Require a durable identity for destructive edits on affected kinds."""
    identity = subject.resolver_identity
    return isinstance(identity, ProfileIdentity) and identity.logical_id is None


SCHEMA_REVISION: Final = 2


def complete_contract(kind: Kind, revision: int) -> inputs.Complete | None:
    """Require exact coverage of the current model for complete authority."""
    feature = FEATURES.by_kind.get(kind)
    if feature is None:
        return None
    contract = feature.model.complete
    if contract is None or revision != contract.revision:
        return None
    body = feature.model.model_fields["spec"].annotation
    if not isinstance(body, type) or not issubclass(body, Input):
        return None
    paths = {*contract.required, *contract.empty_sets}
    return contract if paths == set(body.model_fields) else None


def parse_part(doc: SourceDoc) -> Part:
    """Select a supported input model at the composition boundary."""
    kind = doc.data.get("kind")
    if kind == "Target":
        return inputs.validate_part(doc, TargetPart)
    model = next((f.model for f in FEATURES if f.kind == kind), None)
    return inputs.validate_part(doc, model)


def editor_schema(kind: DocumentKind) -> Json:
    """Generate the editor contract from the registered input."""
    model = TargetPart if kind == "Target" else FEATURES.by_kind[kind].model
    return model.model_json_schema()
