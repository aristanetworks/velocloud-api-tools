"""A configuration and its module rows, and the ``configuration/`` method models.

A profile's or an Edge's configuration holds module rows (``deviceSettings``, ``WAN``,
``QOS``, ``firewall``, ``controlPlane`` and more), each typed by its layer ``L``. A row
keeps the JSON it was read from (``capture_key``), so a module write starts from the
raw data. Also the requests and results of the module reads, inserts and updates, the
application lists, and configuration delete.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import uuid
from collections.abc import Mapping, Sequence
from typing import (
    Annotated,
    Any,
    ClassVar,
    Final,
    Generic,
    Literal,
    Self,
    TypeAliasType,
    TypeIs,
    cast,
    get_args,
    get_origin,
    overload,
    override,
)

from pydantic import (
    MISSING,
    ConfigDict,
    Discriminator,
    Field,
    ModelWrapValidatorHandler,
    PrivateAttr,
    RootModel,
    Tag,
    ValidationInfo,
    model_validator,
)
from pydantic_core import PydanticSerializationError, to_jsonable_python

from pyvelo.client.enums.configuration import (
    ConfigurationBastionState,
    ConfigurationModuleName,
    ConfigurationModuleType,
    ConfigurationScope,
    ConfigurationType,
    python_module_name,
)
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    DeviceSettingsRefs,
    FirewallData,
    QosData,
    WanData,
)
from pyvelo.client.models.configuration.common import segment_id_of
from pyvelo.client.models.configuration.control_plane.root import (
    ControlPlaneData,
)
from pyvelo.client.models.configuration.profile_segments import (
    AddedDefaults,
    AddedSegment,
    SegmentAddition,
    insert_defaults,
    with_additions,
)
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.client.models.configuration.ref_owners import fill_ref_only
from pyvelo.core import (
    Alias,
    ConfigContext,
    NamedDocumentError,
    NoneIsMissing,
    NoneIsZero,
    RowsModifiedConfirmation,
    Tinyint,
    VcoModel,
    VcoTimestamp,
)
from pyvelo.core.base import JsonObject, VcoModelBase, field_models
from pyvelo.core.field_kind import Composed, Edge, Effective, L, Profile
from pyvelo.core.fields import Resolvable
from pyvelo.core.identity import EdgeIdentity, ProfileIdentity
from pyvelo.core.narrowing import is_dict, is_int, is_list
from pyvelo.core.path import Path


def _is_mapping(value: object) -> TypeIs[Mapping[object, object]]:
    return isinstance(value, Mapping)


def capture_key(
    source: Mapping[object, object], key: str, mode: Literal["python", "json"]
) -> object:
    """Snapshot ``source[key]`` as pure JSON, before validation touches it.

    ``MISSING`` if the key is absent or explicitly ``MISSING`` (``refs`` is
    declared ``... | MISSING``, and ``dict(module)`` carries it). JSON-mode
    input is already pure JSON and is deep-copied. Python-mode input may hold
    models at any depth, so it is converted with ``to_jsonable_python`` (models
    dumped by alias). Either way the snapshot shares no containers with the
    caller's objects, so later edits to those cannot change what was captured.
    """
    value = source.get(key, MISSING)
    if value is MISSING:
        return MISSING
    if mode == "json":
        return copy.deepcopy(value)
    return to_jsonable_python(value, by_alias=True)


class ConfigurationModuleBase(VcoModel):
    created: VcoTimestamp
    modified: VcoTimestamp
    id_: Annotated[int, Alias("id")]
    type_: Annotated[ConfigurationModuleType, Alias("type")]
    description: str | None
    configuration_id: Annotated[int | None, Resolvable(ProfileIdentity, lambda i: i.id)]
    enterprise_logical_id: uuid.UUID | None
    schema_version: str | None
    version: str | None
    metadata: dict[str, Any] | None

    _raw_data: object = PrivateAttr(default=MISSING)
    _raw_refs: object = PrivateAttr(default=MISSING)
    _raw_mode: Literal["python", "json"] = PrivateAttr(default="python")
    _is_new: bool = PrivateAttr(default=False)
    _refs_loaded: bool = PrivateAttr(default=True)
    _additions: tuple[SegmentAddition, ...] = PrivateAttr(default=())

    @model_validator(mode="wrap")
    @classmethod
    def _capture_raw(
        cls,
        value: object,
        handler: ModelWrapValidatorHandler[Self],
        info: ValidationInfo,
    ) -> Self:
        if not _is_mapping(value):
            # An existing instance keeps the snapshot it already has.
            return handler(value)
        try:
            raw_data = capture_key(value, "data", info.mode)
            raw_refs = capture_key(value, "refs", info.mode)
        except PydanticSerializationError:
            # Input that cannot become JSON is usually input that does not
            # validate. Let validation report that field-level error first; if
            # it passes, re-raise (pydantic surfaces it as a model-level
            # ``value_error``, since PydanticSerializationError is a ValueError).
            _ = handler(value)
            raise
        module = handler(value)
        module._raw_data = raw_data
        module._raw_refs = raw_refs
        module._raw_mode = info.mode
        context: object = info.context
        loaded = context.get("refs_loaded", True) if _is_mapping(context) else True
        module._refs_loaded = loaded is not False
        data: object = getattr(module, "data", None)
        if module._refs_loaded and isinstance(data, VcoModel):
            fill_ref_only(data, raw_refs)
        return module

    @property
    def raw_data(self) -> object:
        """``data`` exactly as validated; ``MISSING`` if the input had none."""
        return self._raw_data

    @property
    def raw_refs(self) -> object:
        """``refs`` exactly as validated; ``MISSING`` if the input had none."""
        return self._raw_refs

    @property
    def raw_mode(self) -> Literal["python", "json"]:
        """How the module was first validated."""
        return self._raw_mode

    @property
    def is_new(self) -> bool:
        """True only for modules made by :func:`new_edge_module`."""
        return self._is_new

    @property
    def refs_loaded(self) -> bool:
        """Whether the read that produced this module promised its refs.

        A module from ``getConfigurationModules`` or an insert's ``returnData``
        is not loaded, and its ``RefOnly`` fields are ``MISSING``; any other
        is, and an absent ``refs`` key then means no rows. It is the
        validation context key ``"refs_loaded"``, ``True`` when absent.
        """
        return self._refs_loaded

    @property
    def additions(self) -> tuple[SegmentAddition, ...]:
        """The entries the pipeline added to this profile module, in the order added.

        A plan of the module is made against its raw data plus these
        (``plan_module``), so an added entry nobody edited plans no change.
        """
        return self._additions

    def _segments_to_add_to(self) -> tuple[VcoModel, list[Any]]:
        """The module's data and its ``segments`` list.

        For a profile module that has them.

        Raises ``ValueError`` for a module that is not at the profile level or
        whose data has no ``segments`` list.
        """
        if self.config_context is not ConfigContext.PROFILE:
            raise ValueError(
                f"Module {self.id_} is not at the profile level: a segment is "
                "added to the modules of a profile only."
            )
        data: object = getattr(self, "data", MISSING)
        segments: object = getattr(data, "segments", MISSING)
        if isinstance(data, VcoModel) and isinstance(segments, list):
            return data, cast("list[Any]", segments)
        raise ValueError(
            f"The data of module {self.id_} has no `segments`, so it has no "
            "segment to add to."
        )

    def _parse_as(self, model_type: type[VcoModelBase], raw: object) -> Any:
        """*raw* parsed as *model_type* the way this module was first parsed.

        It is parsed at the module's config level.
        """
        context = {"config_level": self.config_context}
        if self._raw_mode == "json":
            return model_type.model_validate_json(json.dumps(raw), context=context)
        return model_type.model_validate(raw, context=context)

    def add_segment_entry(self, entry: Mapping[str, object]) -> VcoModel:
        """Add the segment *entry* to this profile module.

        Return its item of ``data.segments``.

        *entry* is the raw entry, as ``new_segment_entry`` makes it. It is
        recorded as an ``AddedSegment`` (a copy of it), which makes it part of
        the baseline the module is planned against: written as it is, it is
        no change. The item is *entry* parsed as the data's ``segments`` item
        class at this module's config level, and appended to ``data.segments``.

        Raises ``ValueError`` when the module is not at the profile level, has
        no ``segments``, or its data already holds the entry's ``segmentId``.
        """
        data, segments = self._segments_to_add_to()
        (item_type,) = field_models(type(data).model_fields["segments"])
        added = copy.deepcopy(dict(entry))
        item = self._parse_as(item_type, added)
        segment_id: int = item.segment.segment_id
        name: str = item.segment.name
        if segment_id_of(added) != segment_id:
            raise ValueError(
                f"The entry for segment {name!r} has no `segment_id`: give its "
                "`segment` descriptor the segment's ID."
            )
        if any(held.segment.segment_id == segment_id for held in segments):
            raise ValueError(
                f"Segment {name!r} (segment_id {segment_id}) is already in the "
                f"data of module {self.id_}."
            )
        segments.append(item)
        self._additions = (*self._additions, AddedSegment(segment_id, name, added))
        return item

    def add_default_entries(
        self, segment_id: int, entries: Sequence[Mapping[str, object]]
    ) -> None:
        """Insert the raw QoS rules *entries* into a segment's ``defaults``.

        The segment is *segment_id*.

        They are recorded as an ``AddedDefaults``, part of the baseline the
        module is planned against, and inserted, parsed as ``QosRule``, into
        the segment's ``defaults`` (an unset one becomes the list) at the
        place ``with_additions`` gives them in the raw data. QoS modules only.

        Raises ``TypeError`` for another module, and ``ValueError`` when the
        module is not at the profile level or its data has no such segment.
        """
        if getattr(self, "name", None) != "QOS":
            raise TypeError(
                "Default entries are a QoS segment's: this is not a QoS module "
                f"(it is module {self.id_})."
            )
        _, segments = self._segments_to_add_to()
        found = [s for s in segments if s.segment.segment_id == segment_id]
        if not found:
            raise ValueError(
                f"The data of module {self.id_} has no segment with segment_id "
                f"{segment_id} to add default entries to."
            )
        segment = found[0]
        added = tuple(copy.deepcopy(dict(entry)) for entry in entries)
        rules = [self._parse_as(QosRule, entry) for entry in added]
        defaults: object = segment.defaults
        held: list[Any] = list(defaults) if isinstance(defaults, list) else []
        # The place is decided on the raw items (a parsed rule has normalized
        # its match), which stand in the same order as the parsed ones.
        raw_held = self._raw_defaults_of(segment_id)
        if len(raw_held) == len(held):
            placed = insert_defaults(raw_held, added)
            parsed = {id(raw): item for raw, item in zip(raw_held, held, strict=True)}
            parsed |= {id(raw): rule for raw, rule in zip(added, rules, strict=True)}
            segment.defaults = [parsed[id(item)] for item in placed]
        else:
            segment.defaults = [*held, *rules]
        self._additions = (
            *self._additions,
            AddedDefaults(segment_id, segment.segment.name, added),
        )

    def _raw_defaults_of(self, segment_id: int) -> list[object]:
        """The raw ``defaults`` of segment *segment_id*; empty when it has none.

        They are read from the raw data plus the additions so far.
        """
        if self._raw_data is MISSING:
            return []
        raw = with_additions(self._raw_data, self._additions)
        entries: object = raw.get("segments") if isinstance(raw, dict) else None
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, dict) and segment_id_of(entry) == segment_id:
                found: object = entry.get("defaults")
                return list(found) if isinstance(found, list) else []
        return []

    def with_data_parsed_from(
        self, raw_data: object, *, additions: Sequence[SegmentAddition] = ()
    ) -> Self:
        """A copy of this module whose ``data`` is *raw_data* parsed.

        Its raw snapshot is this module's.

        The data is parsed at this module's config level, and its ``RefOnly``
        fields are filled from the refs of the snapshot, as a read does.
        ``plan_module`` of the copy is then the change from this module's raw
        data, plus *additions*, to *raw_data*. ``version``, the raw refs and
        ``refs_loaded`` are this module's. The copy's additions are
        *additions*, never this module's.
        """
        copied = self.model_copy()
        copied._additions = tuple(additions)
        data: object = getattr(self, "data", MISSING)
        if isinstance(data, VcoModel):
            level = self.config_context
            parsed = type(data).model_validate_json(
                json.dumps(raw_data),
                context={"config_level": level} if level is not None else None,
            )
            if self._refs_loaded:
                fill_ref_only(parsed, self._raw_refs)
            object.__setattr__(copied, "data", parsed)
        elif data is not MISSING:
            object.__setattr__(copied, "data", copy.deepcopy(raw_data))
        return copied


class ControlPlaneConfigurationModule(ConfigurationModuleBase):
    name: Literal["controlPlane"] = "controlPlane"
    data: ControlPlaneData

    def mutable_data(self) -> ControlPlaneData:
        return copy.deepcopy(self.data)


class DeviceSettingsConfigurationModule(ConfigurationModuleBase):
    name: Literal["deviceSettings"] = "deviceSettings"
    data: DeviceSettingsData
    refs: DeviceSettingsRefs | MISSING = Field(default=MISSING, frozen=True)

    def mutable_data(self) -> DeviceSettingsData:
        return copy.deepcopy(self.data)


class WanConfigurationModule(ConfigurationModuleBase):
    name: Literal["WAN"] = "WAN"
    data: WanData

    def mutable_data(self) -> WanData:
        return copy.deepcopy(self.data)


class QosConfigurationModule(ConfigurationModuleBase, Generic[L]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    name: Literal["QOS"] = "QOS"
    data: QosData[L]
    refs: dict[str, Any] | MISSING = Field(default=MISSING, frozen=True)

    @property
    @override
    def config_context(self) -> ConfigContext | None:
        """The level of the layer this module is for.

        ``EDGE`` or ``PROFILE``, none for the others.
        """
        return self.data.config_context

    def mutable_data(self) -> QosData[L]:
        return copy.deepcopy(self.data)


class FirewallConfigurationModule(ConfigurationModuleBase, Generic[L]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    name: Literal["firewall"] = "firewall"
    data: FirewallData[L]

    @property
    @override
    def config_context(self) -> ConfigContext | None:
        """The level of the layer this module is for.

        ``EDGE`` or ``PROFILE``, none for the others.
        """
        return self.data.config_context

    def mutable_data(self) -> FirewallData[L]:
        return copy.deepcopy(self.data)


class GenericConfigurationModule(ConfigurationModuleBase):
    name: Literal["analyticsSettings", "atpMetadata"]
    data: dict[str, Any]


_NAMED_MODULES: Final = (
    ControlPlaneConfigurationModule,
    DeviceSettingsConfigurationModule,
    WanConfigurationModule,
    QosConfigurationModule,
    FirewallConfigurationModule,
    GenericConfigurationModule,
)


def module_name(module: ConfigurationModuleBase) -> str:
    """The VCO name of *module*; TypeError for a class that declares no name."""
    if isinstance(module, _NAMED_MODULES):
        return module.name
    raise TypeError(f"{type(module).__name__} declares no module name")


type AnyConfigurationModule[X: (Edge, Profile, Effective, Composed)] = Annotated[
    ControlPlaneConfigurationModule
    | DeviceSettingsConfigurationModule
    | WanConfigurationModule
    | QosConfigurationModule[X]
    | FirewallConfigurationModule[X]
    | GenericConfigurationModule,
    Discriminator(discriminator="name"),
]
"""A module row of the layer ``X``.

Only the QoS and firewall module classes depend on the layer so far; each of
the others joins when its data is converted.
"""

type AnyStoredModule = AnyConfigurationModule[Edge] | AnyConfigurationModule[Profile]
"""A module row of either stored layer, for code that handles both."""


class ConfigurationModuleList(RootModel[list[AnyConfigurationModule[L]]], Generic[L]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    """A list of module rows of one layer.

    A row that does not parse is refused without quoting it.
    """

    model_config: ClassVar[ConfigDict] = ConfigDict(hide_input_in_errors=True)


def _wrong_module(module: object, expected: type) -> TypeError:
    """The error for a module whose class is not the one its name has.

    The module is one of a configuration's ``modules``.
    """
    return TypeError(
        f"the {python_module_name(str(getattr(module, 'name', '?')))} module is a "
        f"{type(module).__name__}, not a {expected.__name__}"
    )


NO_STORED_ROW: Final = "`stored` has no module row named `{name}`: the row is new"
NO_ROW_OF_ID: Final = "no `{name}` row of `stored` has the `id_` {id}: the row is new"
NO_ROW_ID: Final = (
    "several module rows are named `{name}`, and this one gives no `id_`, a whole "
    "number, to say which stored row it is"
)
SEVERAL_OF_ID: Final = (
    "{count} `{name}` rows of {where} have the `id_` {id}, so the `id_` does not "
    "tell them apart"
)
"""Why a row of a named configuration has no stored row, for one of four reasons."""

MASK_IN_ROW: Final = (
    'holds the mask "***", and `stored` has no module row to keep its value from '
    "({why}). The mask would be written to the VCO as the secret. A row keeps the "
    "secrets of the stored row of its `name`, and where several rows have that "
    "name, of the one with its `id_`. Leave the `name` and the `id_` of a row as "
    "they were dumped, or write every secret of the row in full (in a device "
    "settings row, the `data` of each ref row is one)."
)
"""What refuses a mask in a row that has no stored row, where *stored* was given."""


def _named_row(
    row: object, classes: Mapping[str, type[ConfigurationModuleBase]]
) -> tuple[str, dict[object, object]] | None:
    """The ``name`` of *row*, a row of a document, and the row as an object.

    None for a row that is no object, and for one whose ``name`` no class of
    *classes* has.
    """
    if not is_dict(row):
        return None
    name = row.get("name")
    return (name, row) if isinstance(name, str) and name in classes else None


def _row_id(row: Mapping[object, object]) -> int | None:
    """The ``id_`` a document's *row* gives; None where it gives no whole number.

    ``true`` is no ID, though python counts it equal to 1.
    """
    given = row.get("id_")
    return given if is_int(given) else None


def _stored_row(
    name: str,
    row: Mapping[object, object],
    named: Sequence[Mapping[object, object]],
    kept: Sequence[ConfigurationModuleBase],
) -> ConfigurationModuleBase | str:
    """The stored row that is *row*'s own, or why it has none.

    *row* is a row of the document named *name*, *named* are the document's
    rows of that name (*row* among them) and *kept* the stored rows of it.
    Where one row of each has the name, the name says it. Where several have
    it, the row's ``id_`` does: its stored row is the one of that ID, where no
    other row of *named* gives the ID and no other of *kept* has it. So a
    stored row is the row of one document row at most, and position never
    pairs two.
    """
    if not kept:
        return NO_STORED_ROW.format(name=name)
    if len(named) == 1 and len(kept) == 1:
        return kept[0]
    row_id = _row_id(row)
    if row_id is None:
        return NO_ROW_ID.format(name=name)
    given = sum(_row_id(other) == row_id for other in named)
    if given > 1:
        return SEVERAL_OF_ID.format(
            count=given, name=name, where="the document", id=row_id
        )
    its_own = [stored_row for stored_row in kept if stored_row.id_ == row_id]
    if len(its_own) > 1:
        return SEVERAL_OF_ID.format(
            count=len(its_own), name=name, where="`stored`", id=row_id
        )
    return its_own[0] if its_own else NO_ROW_OF_ID.format(name=name, id=row_id)


def _row_document(
    row_class: type[ConfigurationModuleBase],
    row: Mapping[str, object],
    position: int,
    stored: ConfigurationModuleBase | str | None,
) -> JsonObject:
    """``row_class.vco_document`` of *row*, the row at *position* of ``modules``.

    *stored* is the stored row; or why the stored configuration has none for
    this row; or None where no stored configuration was given. A refusal is
    raised for the document: its path is from the document down. A mask
    refused for want of a stored row says why the row has none and what to do
    then (``MASK_IN_ROW``): the row's own refusal advises to give a stored
    model, which the caller did.
    """
    kept = stored if isinstance(stored, ConfigurationModuleBase) else None
    try:
        return row_class.vco_document(row, stored=kept)
    except NamedDocumentError as exc:
        refused = exc
    message = refused.message
    if isinstance(stored, str) and refused.kind == "masked_secret":
        # The row was read with no stored row, so its refusal is that of a
        # document read without ``stored``, whatever mask it is.
        message = MASK_IN_ROW.format(why=stored)
    path = Path(("modules", position, *refused.path.parts))
    # Raised outside the ``except`` block: one refusal, with nothing chained.
    raise NamedDocumentError(message, path, refused.kind)


def _row_documents(
    rows: list[object],
    classes: Mapping[str, type[ConfigurationModuleBase]],
    stored: ConfigurationBase[Any] | None,
) -> list[object]:
    """The rows of a document's ``modules``, each as ``vco_document`` of its class.

    *rows* is plain JSON. A row is read by the class its ``name`` has in
    *classes*, with the row of *stored* that is its own (``_stored_row``); one
    that is no object, or whose ``name`` no class has, is kept as it is.
    """
    kept: dict[str, list[ConfigurationModuleBase]] = {}
    if stored is not None and stored.modules is not MISSING:
        for stored_row in stored.modules:
            kept.setdefault(stored_row.name, []).append(stored_row)
    read = [_named_row(row, classes) for row in rows]
    named: dict[str, list[dict[object, object]]] = {}
    for name, row in filter(None, read):
        named.setdefault(name, []).append(row)
    documents: list[object] = []
    for position, (given, found) in enumerate(zip(rows, read, strict=True)):
        if found is None:
            documents.append(given)
            continue
        name, row = found
        its_row = None
        if stored is not None:
            its_row = _stored_row(name, row, named[name], kept.get(name, ()))
        keyed = cast("Mapping[str, object]", row)
        documents.append(_row_document(classes[name], keyed, position, its_row))
    return documents


def row_classes(
    config: type[ConfigurationBase[Any]],
) -> dict[str, type[ConfigurationModuleBase]]:
    """Each module name with the class of the row *config* holds under it.

    The class is that of the configuration's layer:
    ``QosConfigurationModule[Edge]`` for ``EdgeConfiguration``. It is read from
    the annotation of ``modules``, a list of ``AnyConfigurationModule`` of
    that layer: each member of the alias, with the layer in place of the
    alias's variable where the member depends on it, under each ``name`` it
    takes.
    """
    held = cast("object", config.model_fields["modules"].annotation)
    rows = cast("object", get_args(held)[0])
    alias = cast("object", get_args(rows)[0])
    layer = cast("tuple[object, ...]", get_args(alias))
    value = cast("object", cast("TypeAliasType", get_origin(alias)).__value__)
    union = cast("object", get_args(value)[0])
    members = cast("tuple[type[ConfigurationModuleBase], ...]", get_args(union))
    classes: dict[str, type[ConfigurationModuleBase]] = {}
    for member in members:
        row = member
        if member.__pydantic_generic_metadata__["parameters"]:
            row = member[layer]
        names = get_args(cast("object", row.model_fields["name"].annotation))
        for name in cast("tuple[str, ...]", names):
            classes[name] = row
    return classes


# The configurations come after ``AnyConfigurationModule`` on purpose: a
# parametrized base such as ``ConfigurationBase[Edge]`` takes its module list
# from the alias when it is made, and one made before the alias exists would
# keep it unresolved, with the layer still a type variable.
class ConfigurationBase(VcoModel, Generic[L]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    name: str
    configuration_type: ConfigurationType = ConfigurationType.SEGMENT_BASED
    bastion_state: ConfigurationBastionState | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    description: str | None | MISSING = MISSING
    edge_count: int | None | MISSING = MISSING
    effective: VcoTimestamp | None | MISSING = MISSING
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    logical_id: uuid.UUID | None | MISSING = MISSING
    enterprise_logical_id: uuid.UUID | None | MISSING = MISSING
    modified: VcoTimestamp | None | MISSING = MISSING
    schema_version: str | None | MISSING = MISSING
    version: str | None | MISSING = MISSING
    is_staging: Tinyint | None | MISSING = MISSING
    modules: list[AnyConfigurationModule[L]] | MISSING = MISSING

    @override
    def named_dump(self) -> JsonObject:
        """What a caller sees of the configuration, each row of ``modules`` included.

        ``VcoModel.named_dump`` of the configuration's own fields, and under
        ``modules`` each row as its own ``named_dump()``: by attribute names,
        every secret masked. The rows are dumped one by one because the class
        of a row, which says what its keys are and where its secrets are, is
        known from its ``name`` alone.
        """
        named = super().named_dump()
        if self.modules is not MISSING:
            named["modules"] = [row.named_dump() for row in self.modules]
        return named

    @classmethod
    @override
    def vco_document(  # pyright: ignore[reportIncompatibleMethodOverride]  # the base's signature: the checker reads ``Self`` in a classmethod's parameter as each class
        cls, data: Mapping[str, object], *, stored: Self | None = None
    ) -> JsonObject:
        """*data*, a configuration in attribute names, in the VCO's keys.

        ``VcoModel.vco_document`` of the configuration's own fields. Each row
        of ``modules`` is the ``vco_document`` of its own class, the one its
        ``name`` has (``row_classes``), and its masks take their values from
        the stored row that is its own, wherever either row is in its list.
        That is the row of its ``name`` in *stored*; and where several rows
        have the name, in the document or in *stored* (a repeated insert
        leaves such rows), the one of them with its ``id_``. Among rows of one
        name the ID is the row's identity: a named dump shows it, and a row
        given the ``id_`` of another stored row of its name keeps that row's
        secrets. A row that is no object, or whose ``name`` no class has, is
        kept as given, and so is a ``modules`` that is no list: validation
        refuses them.

        A mask needs one stored row to take its value from, and a secret given
        in full needs none. So a row is read with no stored row, and a mask in
        it is refused (``NamedDocumentError`` of kind ``masked_secret``), where
        *stored* has no row of its name; and among several rows of one name,
        where the row gives no ``id_``, where no stored row has that ID, and
        where two rows of the document give it or two of *stored* have it.
        Position never says which stored row a row is. A row with no stored
        row is a new one: with every secret in full it is taken as given.

        A refusal in a row has its path from the document down
        (``modules[#0].data. ...``, the row by its position in the document).
        What JSON does not have raises ``TypeError`` wherever it is.
        """
        document = super().vco_document(data, stored=stored)
        rows = document.get("modules")
        if is_list(rows):
            document["modules"] = _row_documents(rows, row_classes(cls), stored)
        return document

    @classmethod
    @override
    def named_place(cls, loc: Sequence[int | str]) -> Path:
        """Where a named configuration has what validation places at *loc*.

        ``VcoModel.named_place``, but for a place in a row of ``modules``.
        Validation places that one below the row's ``name``, which says which
        class the row is (``modules``, 0, ``deviceSettings``, ``data``, ...);
        a named document has the row itself there, in the names of its own
        class. So what is below the name is named by that class
        (``row_classes``), and the name is left out:
        ``modules[#0].data.segments[#0].bgp.neighbors[#0].neighbor_as``. A row
        that is no object, or whose ``name`` no class has, is refused as a
        whole, and its place is the row: ``modules[#3]``.
        """
        match tuple(loc):
            case ("modules", position, str(name), *below):
                row_class = row_classes(cls).get(name)
                if row_class is not None:
                    in_row = row_class.named_place(below)
                    return Path(("modules", position, *in_row.parts))
            case _:
                pass
        return super().named_place(loc)

    def _get_module(
        self, module_name: ConfigurationModuleName
    ) -> AnyConfigurationModule[L]:
        if self.modules is MISSING:
            raise ValueError("Configuration has no modules")
        for m in self.modules:
            if m.name == module_name:
                return m
        raise ValueError(
            f"Module '{python_module_name(module_name)}' not found in configuration"
        )

    @overload
    def get_module(
        self, name: Literal[ConfigurationModuleName.DEVICE_SETTINGS]
    ) -> DeviceSettingsConfigurationModule: ...
    @overload
    def get_module(
        self, name: Literal[ConfigurationModuleName.QOS]
    ) -> QosConfigurationModule[L]: ...
    @overload
    def get_module(
        self, name: Literal[ConfigurationModuleName.FIREWALL]
    ) -> FirewallConfigurationModule[L]: ...
    @overload
    def get_module(
        self, name: Literal[ConfigurationModuleName.WAN]
    ) -> WanConfigurationModule: ...
    @overload
    def get_module(
        self, name: Literal[ConfigurationModuleName.CONTROL_PLANE]
    ) -> ControlPlaneConfigurationModule: ...
    @overload
    def get_module(
        self, name: ConfigurationModuleName
    ) -> AnyConfigurationModule[L]: ...

    def get_module(self, name: ConfigurationModuleName) -> AnyConfigurationModule[L]:
        return self._get_module(name)

    def has_module(self, name: ConfigurationModuleName) -> bool:
        if self.modules is MISSING:
            return False
        return any(m.name == name for m in self.modules)

    @property
    def device_settings(self) -> DeviceSettingsConfigurationModule:
        m = self._get_module(ConfigurationModuleName.DEVICE_SETTINGS)
        if not isinstance(m, DeviceSettingsConfigurationModule):
            raise _wrong_module(m, DeviceSettingsConfigurationModule)
        return m

    @property
    def qos(self) -> QosConfigurationModule[L]:
        m = self._get_module(ConfigurationModuleName.QOS)
        if not isinstance(m, QosConfigurationModule):
            raise _wrong_module(m, QosConfigurationModule)
        return m

    @property
    def firewall(self) -> FirewallConfigurationModule[L]:
        m = self._get_module(ConfigurationModuleName.FIREWALL)
        if not isinstance(m, FirewallConfigurationModule):
            raise _wrong_module(m, FirewallConfigurationModule)
        return m

    @property
    def wan(self) -> WanConfigurationModule:
        m = self._get_module(ConfigurationModuleName.WAN)
        if not isinstance(m, WanConfigurationModule):
            raise _wrong_module(m, WanConfigurationModule)
        return m

    @property
    def control_plane(self) -> ControlPlaneConfigurationModule:
        m = self._get_module(ConfigurationModuleName.CONTROL_PLANE)
        if not isinstance(m, ControlPlaneConfigurationModule):
            raise _wrong_module(m, ControlPlaneConfigurationModule)
        return m


class EdgeConfiguration(ConfigurationBase[Edge]):
    _config_context: ConfigContext | None = PrivateAttr(default=ConfigContext.EDGE)


class EnterpriseConfigurationProfile(ConfigurationBase[Profile]):
    _config_context: ConfigContext | None = PrivateAttr(default=ConfigContext.PROFILE)


EMPTY_EDGE_MODULE_DATA: dict[ConfigurationModuleName, dict[str, Any]] = {
    ConfigurationModuleName.FIREWALL: {"segments": []},
    ConfigurationModuleName.QOS: {"segments": []},
}


def new_edge_module(
    name: ConfigurationModuleName, configuration_id: int
) -> FirewallConfigurationModule[Edge] | QosConfigurationModule[Edge]:
    """Build an empty edge-layer module that does not exist on the VCO yet."""
    if name not in EMPTY_EDGE_MODULE_DATA:
        raise ValueError(
            f"Module {python_module_name(name)!r} cannot be inserted as an empty "
            "edge layer"
        )
    now = dt.datetime.now(dt.UTC)
    row: dict[str, Any] = {
        "id": 0,
        "type": "ENTERPRISE",
        "created": now,
        "modified": now,
        "description": None,
        "configurationId": configuration_id,
        "enterpriseLogicalId": None,
        "schemaVersion": None,
        "version": None,
        "metadata": None,
        "name": name.value,
        "data": copy.deepcopy(EMPTY_EDGE_MODULE_DATA[name]),
    }
    module = (
        FirewallConfigurationModule[Edge]
        if name is ConfigurationModuleName.FIREWALL
        else QosConfigurationModule[Edge]
    ).model_validate(row)
    module._is_new = True  # pyright: ignore[reportPrivateUsage]
    return module


class OperatorConfigurationModule(VcoModel):
    is_edge_specific: Tinyint | None | MISSING = MISSING
    name: str | None | MISSING = MISSING
    type_: Annotated[ConfigurationModuleType | None | MISSING, Alias("type")] = MISSING
    version: str | None | MISSING = MISSING


class OperatorConfiguration(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    modules: list[OperatorConfigurationModule] | None | MISSING = MISSING
    name: str | None | MISSING = MISSING


class EnterpriseConfigurationModule(VcoModel):
    edge_specific_data: dict[str, Any] | None | MISSING = MISSING
    is_edge_specific: Tinyint | None | MISSING = MISSING
    name: str | None | MISSING = MISSING
    type_: Annotated[ConfigurationModuleType | None | MISSING, Alias("type")] = MISSING
    version: str | None | MISSING = MISSING


class EnterpriseConfiguration(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    modules: list[EnterpriseConfigurationModule] | None | MISSING = MISSING
    name: str | None | MISSING = MISSING


class Configuration(VcoModel):
    operator: OperatorConfiguration | None | MISSING = MISSING
    enterprise: EnterpriseConfiguration | None | MISSING = MISSING


class ConfigurationModuleUpdate(VcoModel):
    """The ``_update`` payload: raw module data, and refs when they are replaced."""

    data: dict[str, Any]
    refs: dict[str, Any] | MISSING = MISSING


class UpdateConfigurationModule(VcoModel):
    configuration_module_id: Annotated[int, Alias("id")]
    enterprise_id: Annotated[int | MISSING, NoneIsMissing] = MISSING
    version: Annotated[str | MISSING, NoneIsMissing] = MISSING
    update: Annotated[ConfigurationModuleUpdate, Alias("_update")]
    return_data: bool | MISSING = MISSING
    """``True`` asks for the module row as stored in place of a row count."""


class InsertConfigurationModuleResult(VcoModel):
    id_: Annotated[int, Alias("id")]
    rows: int | None | MISSING = MISSING
    error: str | None | MISSING = MISSING


def _module_names() -> frozenset[str]:
    """The ``name`` of each module class of ``AnyConfigurationModule``.

    Whatever the layer.

    The alias stays a plain union with a layer variable in its QoS and firewall
    members (``QosConfigurationModule[X]``), and those classes have their ``name``
    as any other.
    """
    union = cast(
        "object", get_args(cast("object", AnyConfigurationModule.__value__))[0]
    )
    modules = cast("tuple[type[ConfigurationModuleBase], ...]", get_args(union))
    return frozenset(
        name
        for module in modules
        for name in cast(
            "tuple[str, ...]", get_args(module.model_fields["name"].annotation)
        )
    )


_MODULE_NAMES = _module_names()


def _module_or_count(value: object) -> str:
    """``"module"`` for a module or a row whose ``name`` the models know.

    Else ``"count"``.

    The answer to a write is told by its shape, not by which form validates, so
    a module row that fails validation raises its own error, as on any read.
    """
    if isinstance(value, ConfigurationModuleBase):
        return "module"
    if _is_mapping(value):
        name = value.get("name")
        if isinstance(name, str) and name in _MODULE_NAMES:
            return "module"
    return "count"


class UpdateConfigurationModuleResult(
    RootModel[
        Annotated[
            Annotated[AnyConfigurationModule[L], Tag("module")]
            | Annotated[RowsModifiedConfirmation, Tag("count")],
            Discriminator(_module_or_count),
        ]
    ],
    Generic[L],  # noqa: UP046 (one shared constrained L, as a TypeVar)
):
    """An update's answer when it asks for data.

    The module row as stored, of the layer ``L``.

    A VCO that ignores ``returnData`` answers with a row count.
    """


class InsertedConfigurationModule(
    RootModel[
        Annotated[
            Annotated[AnyConfigurationModule[L], Tag("module")]
            | Annotated[InsertConfigurationModuleResult, Tag("count")],
            Discriminator(_module_or_count),
        ]
    ],
    Generic[L],  # noqa: UP046 (one shared constrained L, as a TypeVar)
):
    """An insert's answer when it asks for data.

    The module row as stored, of the layer ``L``.

    A VCO that ignores ``returnData`` answers with the new ID and a row count.
    """


class InsertConfigurationModuleBase(VcoModel):
    description: str | None = ""
    configuration_id: Annotated[int, Resolvable(ProfileIdentity, lambda i: i.id)]
    enterprise_id: Annotated[int | MISSING, NoneIsMissing] = MISSING
    type_: Annotated[ConfigurationScope, Alias("type")] = ConfigurationScope.ENTERPRISE
    return_data: bool | MISSING = MISSING
    """``True`` asks for the module row as stored in place of its ID."""


class InsertQosConfigurationModule(InsertConfigurationModuleBase):
    name: Literal["QOS"] = "QOS"
    data: dict[str, Any]
    refs: dict[str, Any] | MISSING = MISSING


class InsertFirewallConfigurationModule(InsertConfigurationModuleBase):
    name: Literal["firewall"] = "firewall"
    data: dict[str, Any]


type InsertConfigurationModule = Annotated[
    InsertQosConfigurationModule | InsertFirewallConfigurationModule,
    Discriminator(discriminator="name"),
]


class GetConfigurationModules(VcoModel):
    enterprise_id: int | MISSING = MISSING
    configuration_id: Annotated[int, Resolvable(ProfileIdentity, lambda i: i.id)]
    no_data: bool | MISSING = MISSING
    modules: list[ConfigurationModuleName] | MISSING = MISSING


class ConfigurationModuleVersion(VcoModel):
    """A module row as ``getConfigurationModules`` answers with ``noData``.

    Its identity and ``version``, with no data and no refs.
    """

    id_: Annotated[int, Alias("id")]
    name: str
    version: str | None


class GetConfiguration(VcoModel):
    id_: Annotated[int, Alias("id"), Resolvable(ProfileIdentity, lambda i: i.id)] = (
        Field(description="Configuration ID")
    )
    enterprise_id: int | MISSING = MISSING
    with_: Annotated[list[GetConfigurationWith] | MISSING, Alias("with")] = MISSING


class GetIdentifiableApplications(VcoModel):
    enterprise_id: int | MISSING = MISSING
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )
    application_ids: list[int] | MISSING = MISSING


class GetRoutableApplications(VcoModel):
    enterprise_id: int | MISSING = MISSING
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )


class KnownIpPortMapping(VcoModel):
    subnets: list[str] | MISSING = MISSING
    tcp_ports: list[int | tuple[int, int]] | MISSING = MISSING
    udp_ports: list[int | tuple[int, int]] | MISSING = MISSING


class FqdnMapping(VcoModel):
    fqdn_list: Annotated[list[str] | MISSING, Alias("FQDNList")] = MISSING


class ProtocolPortMapping(VcoModel):
    """Port mapping for an application's protocol."""

    tcp_ports: list[int | tuple[int, int]] | MISSING = MISSING
    udp_ports: list[int | tuple[int, int]] | MISSING = MISSING


class ApplicationItem(VcoModel):
    """A VeloCloud application definition used for DPI classification."""

    id_: Annotated[int, Alias("id")]
    name: str | MISSING = MISSING
    display_name: str
    class_: Annotated[int, Alias("class")]
    description: str
    known_ip_port_mapping: KnownIpPortMapping
    fqdn_mapping: Annotated[FqdnMapping | MISSING, Alias("FQDNMapping")] = MISSING
    protocol_port_mapping: ProtocolPortMapping
    do_not_slow_learn: Tinyint | MISSING = MISSING
    must_not_perform_dpi: Annotated[Tinyint | MISSING, NoneIsZero] = MISSING


class GetApplicationsResult(VcoModel):
    applications: list[ApplicationItem]
    application_classes: list[str]
    application_class_to_application: dict[str, list[int]]
    application_to_application_class: dict[str, int]
    custom_app_ids: list[int] | MISSING = MISSING
    metadata: Annotated[dict[str, Any] | MISSING, Alias("metaData")] = MISSING


class GetAllApplicationsResult(VcoModel):
    all: GetApplicationsResult
    routable: GetApplicationsResult


class GetAnalyticsConfiguration(VcoModel):
    enterprise_id: int | MISSING = MISSING


class GetAnalyticsConfigurationResult(VcoModel):
    analytics: dict[str, Any] | None | MISSING = MISSING


class DeleteConfiguration(VcoModel):
    """Request to delete a configuration/profile."""

    id_: Annotated[int, Alias("id"), Resolvable(ProfileIdentity, lambda i: i.id)]
    enterprise_id: int | MISSING = MISSING


class ConfigurationUpdate(VcoModel):
    """The ``_update`` payload of a configuration's own attributes."""

    name: str | MISSING = MISSING
    description: str | None | MISSING = MISSING


class UpdateConfiguration(VcoModel):
    """Request to change a configuration's own attributes, such as its name."""

    id_: Annotated[int, Alias("id"), Resolvable(ProfileIdentity, lambda i: i.id)]
    enterprise_id: int | MISSING = MISSING
    update: Annotated[ConfigurationUpdate, Alias("_update")]


class DeleteConfigurationModule(VcoModel):
    """Request to delete one module of a configuration, by the module's ID."""

    id_: Annotated[int, Alias("id")]
    enterprise_id: Annotated[int | MISSING, NoneIsMissing] = MISSING


__all__ = [
    "EMPTY_EDGE_MODULE_DATA",
    "AnyConfigurationModule",
    "AnyStoredModule",
    "Configuration",
    "ConfigurationBase",
    "ConfigurationModuleBase",
    "ConfigurationModuleUpdate",
    "ConfigurationModuleVersion",
    "ConfigurationUpdate",
    "ControlPlaneConfigurationModule",
    "DeleteConfiguration",
    "DeleteConfigurationModule",
    "DeviceSettingsConfigurationModule",
    "EdgeConfiguration",
    "EnterpriseConfigurationModule",
    "EnterpriseConfigurationProfile",
    "FirewallConfigurationModule",
    "GetAnalyticsConfiguration",
    "GetAnalyticsConfigurationResult",
    "GetApplicationsResult",
    "GetConfiguration",
    "GetConfigurationModules",
    "GetIdentifiableApplications",
    "GetRoutableApplications",
    "InsertConfigurationModule",
    "InsertConfigurationModuleResult",
    "InsertedConfigurationModule",
    "OperatorConfiguration",
    "OperatorConfigurationModule",
    "QosConfigurationModule",
    "UpdateConfiguration",
    "UpdateConfigurationModule",
    "UpdateConfigurationModuleResult",
    "WanConfigurationModule",
    "module_name",
    "new_edge_module",
    "row_classes",
]
