"""Plan the write of a configuration module.

The write is the raw data as read, plus the caller's changes.

``plan_module`` is the one way a typed model becomes a write payload. The payload
starts from the JSON the module was read from (``raw_data``), so keys the model
does not know, values it coerced and defaults it added never reach the VCO. Only
what the caller changed (the difference between the module as re-parsed from the
raw JSON and the model as it is now) is applied to it.

After the plan: ``client.configuration.write_module`` sends it as an update or an insert
(the requests are built here) that asks for the module as stored
(``returnData``), and reads the module back when the VCO answers without it.
An insert is always read back, with its refs, because its row does not promise
them.
An update none of whose changes the check can find stored is sent without
``returnData`` and read back too: the VCO then answers with a row count, which
says whether it stored the write, and a row cannot.
``check_module_write`` (``pyvelo.client.module_check``) then compares what the
VCO stored with what the plan meant to change. When every planned change is
stored, the write returns the module as stored, with what else the VCO
changed (``server_changes``); otherwise it raises ``ConfigConflictError`` or
``WriteNotAppliedError``, which list the lost edits, or
``WriteOutcomeUnknownError`` when the module as stored could not be read.

Segment reconciliation: an edge module may lack a segment entry that its profile
has. The write then carries an empty entry for it (the profile's descriptor and
no rules; a deviceSettings entry also has an empty ``routes.static``, which the
Orchestrator requires), so the edge layer has a place to hold the segment.
Those entries follow the edge's own, in the profile's order, also when the caller's
data already holds one, in whatever place (a lookup added its placeholder, which
the caller may have edited): a lookup never changes what is written.
Reconciliation never writes only to reconcile: with no change from the caller the
plan is ``none``. A segment the caller deletes from the edge layer that the profile has
comes back as that empty entry: the edge cannot drop what it inherits.

Refs: the refs of a write are derived from the data, never given. A ref row goes
with an identity that the data holds or that only the row says (``OwnsRef`` and
``RefOnly``); the plan compares those identities as read and now
(``pyvelo.client.derived_refs``). A row is added for one that appeared and
removed for one that went, and the plan then sends the complete refs, every other
row as read. A write of a deviceSettings or QOS module with segments always
sends its refs, as read when nothing changed in them, because the VCO runs its
processors on every such write. A module read without its refs
(``module.refs_loaded`` false) cannot be written with an edit to an owner, or
with segments (``RefsNotLoadedError``); any other plan of it sends no refs.

Rebase: ``rebase_onto`` is the plan of a module that another write changed
after it was read, applied to the module as it is now: the caller's edits (the
plan's changes) go onto the fresh data, and the write goes on with the fresh
version. It is for a module written after a profile's device settings (see
``client.configuration.write_module``).

Missing defaults: every QoS segment of a profile holds the template's four
``defaults`` rules, which the VCO does not enforce. ``plan_module`` pairs the
rules of each segment with the template's (``pair_defaults``) and warns of
those a segment lacks (``defaults_repaired``). When the module is written for
another reason it adds them, from the template, in template order; a module
with nothing else to write is not written just to repair. A list the
template does not describe (an item it has no entry for, or an entry whose
name the list holds under another ``match``) is left alone, with a warning
(``defaults_not_template``). The repaired entries are no change of the
caller's: ``changes`` leave them out and ``data`` has them.

Legacy keys: a firewall segment entry has no ``outboundOverride`` (the VCO and the
edge do not know it), but an older version of this library may have written one.
A write of a firewall module drops it from every segment entry, and the plan lists
each removal as a change. A plan with nothing else to write stays ``none``: the key
is reported (``legacy_keys``) and left, never written just to strip it.
"""

import copy
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Final, Literal, cast

from pydantic import MISSING
from pydantic_core import to_jsonable_python

from pyvelo.client.derived_refs import (
    DerivedRefs,
    PlanWarning,
    RefChange,
    changed_owner_paths,
    derive_refs,
    sends_refs_always,
)
from pyvelo.client.enums.configuration import python_module_name
from pyvelo.client.exceptions import (
    ConfigConflictError,
    FixedListError,
    HubListError,
    LossyFieldError,
    RefsNotLoadedError,
    SegmentSetError,
    VersionRequiredError,
)
from pyvelo.client.hub_services import (
    HubServiceTable,
    hub_list_fields,
    missing_service_error,
)
from pyvelo.client.models.configuration.common import (
    SEGMENT_LISTS,
    placeholder_segment,
    segment_id_of,
)
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.profile_segments import (
    AddedDefaults,
    AddedSegment,
    SegmentAddition,
    insert_defaults,
    pair_defaults,
    repaired_entry,
    with_additions,
)
from pyvelo.client.models.configuration.ref_owners import (
    fill_ref_only,
    segment_object_ids,
)
from pyvelo.client.module_plan import MissingDefaults, ModulePlan, WriteOperation
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleBase,
    ConfigurationModuleUpdate,
    FirewallConfigurationModule,
    InsertConfigurationModule,
    InsertFirewallConfigurationModule,
    InsertQosConfigurationModule,
    QosConfigurationModule,
    UpdateConfigurationModule,
)
from pyvelo.core import ConfigContext, VcoModel
from pyvelo.core.base import IdentityLookup, missing_if_none
from pyvelo.core.field_kind import Edge, Profile
from pyvelo.core.fixed_list import fixed_list_violations
from pyvelo.core.json import same_json
from pyvelo.core.layers import UnflaggedInUse, unflagged_in_use_at
from pyvelo.core.merge import nested_under
from pyvelo.core.model import Layered
from pyvelo.core.names import ChangeNames, named_path
from pyvelo.core.narrowing import is_dict, is_list
from pyvelo.core.path import Key, Path, PathPart
from pyvelo.core.rebase import (
    PairedList,
    RawChange,
    find_lossy_assignments,
    is_override_flag,
    mark_added_items,
    raw_changes,
    rebase,
)
from pyvelo.core.response_check import (
    PlannedChange,
    ResponseCheck,
    Rewrites,
    ServerChange,
    check_response,
)

MODULE_REWRITES: Final[dict[str, Rewrites]] = {
    "deviceSettings": Rewrites(
        # The edge client connector's name is derived; the models do not have it.
        server_owned=(("**", "clientConnector", "name"),),
        readded=(
            ("segments", "*", "ecmp"),
            ("segments", "*", "ospf", "v6Detail"),
            ("segments", "*", "bgp", "v6Detail", "ospf"),
            # No path is known for fips, so it is matched anywhere.
            ("**", "fips"),
        ),
        ipv6=True,
    ),
}
"""Per module name, the rewrites of the VCO that no model field is marked for.

Seeded from what is known of the VCO's rewrites; a rewrite a live test finds
is added here. A firewall or QoS rule's ``ruleLogicalId`` and a WAN link's
``internalId`` are ``ServerOwned`` fields instead.
"""


def data_model(module: ConfigurationModuleBase) -> type[VcoModel] | None:
    """The class of the module's data, when it is a model."""
    data: object = getattr(module, "data", None)
    return type(data) if isinstance(data, VcoModel) else None


LEGACY_SEGMENT_KEYS: Final[dict[str, tuple[str, ...]]] = {
    "firewall": ("outboundOverride",),
}
"""Per module, the keys of a segment entry that the VCO and the edge do not have.

A write drops them (``drop_legacy_keys``); a plan reports them either way.
"""


def _legacy_model(
    module_name: str, level: ConfigContext | None
) -> type[VcoModel] | None:
    """The data model of a module in ``LEGACY_SEGMENT_KEYS`` at config level *level*.

    It is an edge's but for the profile's, to address a path by its keys; None
    for another module.
    """
    if module_name != "firewall":
        return None
    return (
        FirewallData[Profile] if level is ConfigContext.PROFILE else FirewallData[Edge]
    )


def wire_dump(model: VcoModel, level: ConfigContext | None) -> dict[str, Any]:
    """The JSON a model is written as, at config level *level*.

    The dump of an item an ``add`` built is an ``AddedItem`` (``mark_added_items``),
    so a save pairs it with no item as read.
    """
    dump = model.model_dump(
        mode="json",
        by_alias=True,
        context={"config_level": level} if level else None,
    )
    mark_added_items(model, dump)
    return dump


def _described(entries: Sequence[object]) -> list[object]:
    """The segment ID of each entry that has a ``segment`` descriptor object."""
    return [
        segment_id_of(entry)
        for entry in entries
        if is_dict(entry) and is_dict(entry.get("segment"))
    ]


def missing_segments(
    edge_data: object, profile_data: object, module_name: str
) -> list[dict[str, Any]]:
    """Empty segment entries for the profile's segments that the edge does not have.

    Segments are matched by ``segmentId``, in profile order. Nothing for a module
    that has no segment lists, for data that is not an object, or for a
    ``segments`` that is not a list (an absent or null one on the edge side is an
    empty list). An entry without a ``segmentId`` is skipped on the profile side;
    one on the edge side (a descriptor whose ID is not a number) means the
    edge's segments cannot be matched with the profile's, so nothing is added.
    """
    if module_name not in SEGMENT_LISTS:
        return []
    if not (is_dict(edge_data) and is_dict(profile_data)):
        return []
    profile_segments = profile_data.get("segments")
    edge_segments: object = edge_data.get("segments")
    if edge_segments is None:
        edge_segments = []
    if not (is_list(profile_segments) and is_list(edge_segments)):
        return []
    seen = [segment_id_of(entry) for entry in edge_segments]
    if any(type(segment_id) is not int for segment_id in _described(edge_segments)):
        return []
    missing: list[dict[str, Any]] = []
    for entry in profile_segments:
        segment_id = segment_id_of(entry)
        if segment_id is None or segment_id in seen:
            continue
        seen.append(segment_id)  # a profile that repeats an id still gets one entry
        missing.append(
            placeholder_segment(cast("Mapping[str, object]", entry), module_name)
        )
    return missing


def with_hub_rows(
    plan: ModulePlan,
    *,
    added: Sequence[Mapping[str, object]],
    removed: Sequence[Mapping[str, object]],
    segments: Mapping[int, str] | None = None,
) -> ModulePlan:
    """*plan* with the hub ref rows of a save's role steps.

    The *removed* rows are out of its refs and the *added* rows in.

    The role calls make a hub's service and its row, which the plan of the
    device settings module, made before them, cannot know. A row is told by its
    ``ref``, ``enterpriseObjectId`` and ``segmentObjectId``; each *removed*
    one is a row of the refs, and the refs hold it no more. A name with a
    change is a list, and is left out when it has no row. Each row also
    becomes a ``RefChange`` of the plan, matched by its ``enterpriseObjectId``
    and ``segmentObjectId``, so that the write holds the VCO to it
    (``check_refs``) and ``render()`` lists it. *segments* names a segment by
    its object ID, for the line of ``render()``.

    Raises ``ValueError`` for a plan that is no update with refs, and for a
    removed row the refs do not hold.
    """
    if plan.operation != "update" or plan.refs is None:
        raise ValueError(
            f"{python_module_name(plan.name)}: hub rows go with an update that "
            "sends refs, and this "
            f"plan is {
                'an update with no refs'
                if plan.operation == 'update'
                else plan.operation
            }"
        )
    names = segments or {}
    refs = copy.deepcopy(plan.refs)
    changes: list[RefChange] = []

    def change(row: Mapping[str, object], *, adding: bool) -> RefChange:
        segment_object_id = row.get("segmentObjectId")
        return RefChange(
            added=adding,
            name=str(row["ref"]),
            segment=names.get(segment_object_id)
            if isinstance(segment_object_id, int)
            else None,
            row=copy.deepcopy(dict(row)),
            match="enterpriseObjectId",
            value=row.get("enterpriseObjectId"),
            segment_object_id=segment_object_id
            if isinstance(segment_object_id, int)
            else None,
            owner=None,
        )

    def held(name: str) -> list[dict[str, Any]]:
        value = refs.get(name)
        if is_list(value):
            return [cast("dict[str, Any]", row) for row in value]
        return [] if value is None else [cast("dict[str, Any]", value)]

    for row in removed:
        name = str(row["ref"])
        rows = held(name)
        index = next(
            (
                i
                for i, r in enumerate(rows)
                if is_dict(r)
                and r.get("enterpriseObjectId") == row.get("enterpriseObjectId")
                and r.get("segmentObjectId") == row.get("segmentObjectId")
            ),
            None,
        )
        if index is None:
            raise ValueError(
                f"{python_module_name(plan.name)}: the refs hold no {name} row "
                "for object "
                f"{row.get('enterpriseObjectId')} in segment object "
                f"{row.get('segmentObjectId')}, so there is none to remove"
            )
        change_made = change(rows[index], adding=False)
        del rows[index]
        if rows:
            refs[name] = rows
        else:
            del refs[name]
        changes.append(change_made)
    for row in added:
        name = str(row["ref"])
        refs[name] = [*held(name), copy.deepcopy(dict(row))]
        changes.append(change(row, adding=True))
    return replace(plan, refs=refs, ref_changes=(*plan.ref_changes, *changes))


def has_version(module: ConfigurationModuleBase) -> bool:
    """Whether *module* has a version: a non-empty string.

    ``None``, ``MISSING`` and ``""`` are no version; ``"0"`` is one.
    """
    version: object = module.version
    return isinstance(version, str) and version != ""


def update_request(
    module: ConfigurationModuleBase,
    plan: ModulePlan,
    enterprise_id: int | None,
    *,
    return_data: bool = True,
) -> UpdateConfigurationModule:
    """The request that writes *plan* to *module*, at the version it was read.

    A module with no version (``has_version``) is refused
    (``VersionRequiredError``) unless the plan is ``unconditional``, and is then
    sent with no ``version``. With *return_data* it asks for the module row as
    stored.
    """
    if not has_version(module) and not plan.unconditional:
        raise VersionRequiredError(plan.name)
    return UpdateConfigurationModule(
        configuration_module_id=module.id_,
        enterprise_id=missing_if_none(enterprise_id),
        version=module.version or MISSING,
        update=ConfigurationModuleUpdate(
            data=plan.data,
            refs=missing_if_none(plan.refs),
        ),
        return_data=True if return_data else MISSING,
    )


def insert_request(
    module: ConfigurationModuleBase, plan: ModulePlan, enterprise_id: int | None
) -> InsertConfigurationModule:
    """The request that inserts *plan* as a new module of *module*'s configuration.

    It asks for the new module's row.

    Only a firewall or QoS module is inserted (``TypeError`` otherwise); a QoS
    one carries the plan's refs when it has any, and a firewall one never does:
    its request has no ``refs``, and no firewall field declares an owner.
    Raises ``ValueError`` if *module* has no ``configuration_id``.
    """
    configuration_id = module.configuration_id
    if configuration_id is None:
        raise ValueError("Cannot insert module: it has no configuration ID")
    enterprise = missing_if_none(enterprise_id)
    if isinstance(module, FirewallConfigurationModule):
        return InsertFirewallConfigurationModule(
            configuration_id=configuration_id,
            data=plan.data,
            enterprise_id=enterprise,
            return_data=True,
        )
    if isinstance(module, QosConfigurationModule):
        return InsertQosConfigurationModule(
            configuration_id=configuration_id,
            data=plan.data,
            refs=missing_if_none(plan.refs),
            enterprise_id=enterprise,
            return_data=True,
        )
    raise TypeError(f"Cannot insert module type: {type(module).__name__}")


def drop_legacy_keys(data: object, module_name: str) -> None:
    """Remove from *data*'s segment entries the keys *module_name* does not have."""
    keys = LEGACY_SEGMENT_KEYS.get(module_name)
    if not (keys and is_dict(data)):
        return
    segments = data.get("segments")
    if not is_list(segments):
        return
    for entry in segments:
        if is_dict(entry):
            for key in keys:
                _ = entry.pop(key, None)


def legacy_key_paths(
    data: object, module_name: str, level: ConfigContext | None
) -> tuple[Path, ...]:
    """Where *data* has keys that ``drop_legacy_keys`` would remove.

    *data* is a module's data at config level *level*.
    """
    model = _legacy_model(module_name, level)
    if model is None:
        return ()
    stripped = copy.deepcopy(data)
    drop_legacy_keys(stripped, module_name)
    return tuple(c.path for c in raw_changes(data, stripped, model))


def _overrides_turned_on(
    changes: tuple[RawChange, ...], model_type: type[VcoModel] | None
) -> tuple[Path, ...]:
    """The section or item of each change that turns an override flag on.

    A flag turned on is one whose value was ``false`` or absent and is now
    ``true``. Nothing without a model: a plain dict has no flags to tell.
    """
    if model_type is None:
        return ()
    return tuple(
        Path(change.path.parts[:-1])
        for change in changes
        if change.after is True
        and change.before is not True
        and is_override_flag(model_type, change.path)
    )


def _attribute(obj: object, name: str) -> object:
    """``getattr`` typed ``object``; ``MISSING`` if there is no such attribute."""
    value: object = getattr(obj, name, MISSING)
    return value


def _module_level(module: ConfigurationModuleBase) -> ConfigContext | None:
    """The config level of *module*, None for an object that has none."""
    level = _attribute(module, "config_context")
    return level if isinstance(level, ConfigContext) else None


def _document_model(
    planned: type[VcoModel] | None, module: ConfigurationModuleBase
) -> type[VcoModel] | None:
    """The class of the data planned, else that of ``module.data``, else None."""
    if planned is not None:
        return planned
    data = _attribute(module, "data")
    return type(data) if isinstance(data, VcoModel) else None


def _reparse[M: VcoModel](
    model_type: type[M], raw: object, mode: Literal["python", "json"]
) -> M:
    """Parse *raw* the way the module was first parsed."""
    if mode == "json":
        return model_type.model_validate_json(json.dumps(raw))
    return model_type.model_validate(raw)


@dataclass(frozen=True)
class ReadData:
    """A module's raw data, as ``plan_module`` compares it with an edit."""

    module: ConfigurationModuleBase
    extra: list[dict[str, Any]]
    """The profile's segment entries the edge module lacks (none at the profile
    level)."""
    reconciled: Any
    """The raw data plus *extra*: the module as read, as the VCO would store it
    reconciled."""
    planned_from: Any
    """*reconciled* plus the entries added to a profile module
    (``module.additions``)."""

    def model[M: VcoModel](self, model_type: type[M]) -> M:
        """``planned_from`` parsed as *model_type*, the way the module was first parsed.

        The refs as read are filled in when the module has them. This is the
        baseline of the plan: the module as read, with an edge's placeholders
        and a profile's additions.
        """
        parsed = _reparse(model_type, self.planned_from, self.module.raw_mode)
        if self.module.refs_loaded:
            fill_ref_only(parsed, self.module.raw_refs)
        return parsed


def read_data(
    module: ConfigurationModuleBase,
    *,
    level: ConfigContext | None,
    profile: ConfigurationModuleBase | None = None,
) -> ReadData:
    """The data of *module* as read, ready to parse: the one baseline of a plan.

    An edge module (any *level* but the profile's) gets the placeholders of
    the segments the *profile*'s module of the same name has and it lacks; a
    profile module gets the entries the pipeline added to it. ``plan_module``
    builds its baseline from this, and so does the reference check of a
    ``ConfigState`` plan. *module* must carry raw data.
    """
    raw = module.raw_data
    extra: list[dict[str, Any]] = []
    if profile is not None and level is not ConfigContext.PROFILE:
        extra = missing_segments(raw, profile.raw_data, str(_attribute(module, "name")))
    reconciled = copy.deepcopy(raw)
    _add_segments(reconciled, extra)
    # What the pipeline added to a profile module is part of what the plan
    # compares with (R'), but not of the data as read: only that is what is
    # stored, so it decides whether there is anything to write and what the
    # refs compare with.
    additions = module.additions if level is ConfigContext.PROFILE else ()
    planned_from = with_additions(reconciled, additions) if additions else reconciled
    return ReadData(module, extra, reconciled, planned_from)


def _segment_name(placeholder: Mapping[str, Any]) -> str:
    descriptor = cast("Mapping[str, object]", placeholder["segment"])
    name = descriptor.get("name")
    return name if isinstance(name, str) else str(descriptor.get("segmentId"))


def _add_segments(data: object, entries: list[dict[str, Any]]) -> None:
    """Append *entries* to the ``segments`` of *data*.

    This includes an absent or null one.
    """
    if not (entries and is_dict(data)):
        return
    segments = data.get("segments")
    if is_list(segments):
        segments.extend(entries)
    else:  # absent or null
        data["segments"] = list(entries)


def _with_reconciled_segments(
    current: dict[str, Any],
    baseline: dict[str, Any],
    extra: list[dict[str, Any]],
) -> dict[str, Any]:
    """*current* with the reconciled segments after its own, in the profile's order.

    The segments of *extra* are the ones reconciliation adds. *current* may hold
    an entry for one (a lookup added its placeholder, which the caller may have
    edited), in whatever place; it is kept as it is and moved to where the
    reconciled data has it. One *current* lacks is the baseline's. Without the
    baseline's entry the segment would read as the caller deleting it (typed
    data, in the rebase) or as a change to ``segments`` (a plain dict, which is
    the payload). The entries of the edge's own segments keep the caller's
    order. An absent or null ``segments`` in *current* is an empty list.
    """
    current_segments: object = current.get("segments")
    if current_segments is None:
        current_segments = []
    baseline_segments = baseline.get("segments")
    if not (extra and is_list(current_segments) and is_list(baseline_segments)):
        return current
    ids = [segment_id_of(placeholder) for placeholder in extra]
    own = [e for e in current_segments if segment_id_of(e) not in ids]
    reconciled: list[object] = []
    for segment_id in ids:
        entries = [e for e in current_segments if segment_id_of(e) == segment_id]
        if not entries:
            baseline_entry = next(
                (e for e in baseline_segments if segment_id_of(e) == segment_id), None
            )
            entries = [] if baseline_entry is None else [baseline_entry]
        reconciled.extend(entries)
    return {**current, "segments": [*own, *reconciled]}


def _plain_json(value: Mapping[str, object]) -> dict[str, Any]:
    """A new dict of *value* as the request would write it.

    It is plain JSON, sharing nothing with *value*.
    """
    return cast("dict[str, Any]", to_jsonable_python(dict(value), by_alias=True))


def _segment_names(data: object) -> dict[object, str]:
    """The name of each segment entry of *data*, by ``segmentId``, in order.

    Entries without an ID are skipped.
    """
    segments = data.get("segments") if is_dict(data) else None
    if not is_list(segments):
        return {}
    return {
        segment_id: _segment_name(cast("Mapping[str, Any]", entry))
        for entry in segments
        if (segment_id := segment_id_of(entry)) is not None
    }


def _segment_set_error(
    module_name: str, added: list[str], removed: list[str]
) -> SegmentSetError:
    """The refusal of a one-module plan that changes its segments.

    The plan adds the segments *added* or removes *removed*. The modules are
    named by their python names.
    """
    module = python_module_name(module_name)
    settings, qos, firewall = (
        python_module_name(name) for name in ("deviceSettings", "QOS", "firewall")
    )
    did = [
        f"{verb} {', '.join(map(repr, names))}"
        for verb, names in (("adds", added), ("removes", removed))
        if names
    ]
    message = (
        f"{module}: the edit {' and '.join(did)}, but the segments of a "
        f"profile are the same in its three modules ({settings}, {qos} and "
        f"{firewall}), and one module alone cannot change them."
    )
    if added:
        patch = json.dumps({"segments": {name: {"_op": "add"} for name in added}})
        message += (
            f" Assign a segment through the pipeline, which makes its entry in "
            f"all three modules: send the patch {patch} "
            f'(pipeline.assign_segment(state, "{added[0]}")).'
        )
    if removed:
        message += (
            " A segment of a profile is removed from all three modules together, "
            "which is not supported: leave it in the data."
        )
    return SegmentSetError(
        message,
        module_name=module_name,
        segments=(*added, *removed),
        modules=(module_name,),
    )


def _check_segment_set(module_name: str, as_read: object, payload: object) -> None:
    """Raise ``SegmentSetError`` when *payload*'s segments are not those of *as_read*.

    They are compared by ``segmentId``.
    """
    read, written = _segment_names(as_read), _segment_names(payload)
    added = [name for key, name in written.items() if key not in read]
    removed = [name for key, name in read.items() if key not in written]
    if added or removed:
        raise _segment_set_error(module_name, added, removed)


def _hub_list(entry: object, path: tuple[str, ...]) -> dict[tuple[str, str], str]:
    """The hubs of the list at *path* of the segment entry *entry*.

    Keyed by ``(type, logicalId)``, with their names, in order.
    """
    node = entry
    for key in path:
        node = node.get(key) if is_dict(node) else None
    hubs: dict[tuple[str, str], str] = {}
    for item in node if is_list(node) else []:
        if not is_dict(item):
            continue
        logical_id, kind, name = (
            item.get("logicalId"),
            item.get("type"),
            item.get("name"),
        )
        hubs[(str(kind), str(logical_id).lower())] = (
            name if isinstance(name, str) and name else str(logical_id)
        )
    return hubs


def _hub_patch(segment: str, path: tuple[str, ...], change: dict[str, Any]) -> str:
    """The patch text that makes *change* to the list at *path* of *segment*.

    *path* is in attribute names, as every key of a patch pyvelo writes is.
    """
    node: dict[str, Any] = change
    for key in reversed(path):
        node = {key: node}
    return json.dumps({"segments": {segment: node}})


def _hub_list_error(
    module_name: str, changes: list[tuple[str, tuple[str, ...], str, bool]]
) -> HubListError:
    """The refusal of a one-module plan that adds or removes the hubs of *changes*.

    Each change is ``(segment, list path, hub, added)``, the list's path in
    attribute names. The module is named by its python name, which the call
    the message gives takes.
    """
    module = python_module_name(module_name)
    segments = list(dict.fromkeys(segment for segment, _, _, _ in changes))
    lists = list(dict.fromkeys(".".join(path) for _, path, _, _ in changes))
    hubs = list(dict.fromkeys(hub for _, _, hub, _ in changes))
    did = "; ".join(
        f"{'adds' if added else 'removes'} {hub!r} "
        f"{'to' if added else 'from'} {'.'.join(path)} of {segment!r}"
        for segment, path, hub, added in changes
    )
    segment, path, hub, added = changes[0]
    example = _hub_patch(
        segment,
        path,
        {"+": {"_op": "add", "name": hub}} if added else {hub: {"_op": "delete"}},
    )
    message = (
        f"{module}: the edit {did}. A hub added to or removed from these "
        "lists needs its role set or cleared on the hub's service, which one "
        "module write cannot do, so the VCO would list a hub no Edge can use "
        "(or a hub whose roles are lost). The pipeline sets the roles as steps "
        "of the save, in the order the UI does: send the change as a patch, for "
        f"example {example} "
        f'(pipeline.apply(state, module="{module}", patch=...)), then '
        "pipeline.save(state)."
    )
    return HubListError(
        message,
        segment=segments[0] if len(segments) == 1 else None,
        lists=lists,
        hubs=hubs,
    )


def _check_hub_lists(module_name: str, as_read: object, payload: object) -> None:
    """Raise ``HubListError`` when a segment of *payload* has other hubs than *as_read*.

    The hubs are those of a hub list, compared by ``(type, logicalId)``.

    A reorder is no change of members. Segments are matched by ``segmentId``.
    """
    held = as_read.get("segments") if is_dict(as_read) else None
    read_by_id = (
        {segment_id_of(entry): entry for entry in held if is_dict(entry)}
        if is_list(held)
        else {}
    )
    segments = payload.get("segments") if is_dict(payload) else None
    changes: list[tuple[str, tuple[str, ...], str, bool]] = []
    for entry in segments if is_list(segments) else []:
        if not is_dict(entry):
            continue
        before = read_by_id.get(segment_id_of(entry))
        if before is None:
            continue
        name = _segment_name(cast("Mapping[str, Any]", entry))
        for field in hub_list_fields():
            # Read at the wire keys, named in the refusal by the attributes.
            read = _hub_list(before, field.path)
            written = _hub_list(entry, field.path)
            changes.extend(
                (name, field.python_path, hub_name, True)
                for key, hub_name in written.items()
                if key not in read
            )
            changes.extend(
                (name, field.python_path, hub_name, False)
                for key, hub_name in read.items()
                if key not in written
            )
    if changes:
        raise _hub_list_error(module_name, changes)


def _defaults_path(name: str) -> Path:
    """The path of the ``defaults`` of the segment *name*, as a warning shows it."""
    return Path(("segments", Key(name), "defaults"))


def _flag_off_warning(found: UnflaggedInUse, model: type[VcoModel]) -> PlanWarning:
    """The warning for an edge object the backend uses although its flag is off.

    *found* names the object by the keys the VCO uses; *model* is the class of
    the module's data, which gives each field its attribute name. The path,
    the field, the flag and the two patches of the message are written in
    attribute names, and each item by the key *found* has for it: a patch is
    built under the parts of the path as shown, so what the message shows is
    what ``apply`` takes.
    """
    parts: list[PathPart] = []
    for key, item in found.steps:
        parts.append(key)
        if item is not None:
            parts.append(Key(item))
    path = named_path(Path(parts), model)
    flag = named_path(Path((*parts, found.flag)), model).parts[-1]
    segments = [(key, item) for key, item in found.steps if item is not None]
    where = (
        f" of segment {segments[0][1]!r}"
        if len(segments) == 1 and segments[0][0] == "segments"
        else f" at {path}"
    )
    inherit = json.dumps(nested_under(path, None))
    keep = json.dumps(nested_under(path, {}))
    return PlanWarning(
        "flag_off_in_use",
        path,
        f"The edge stores {path.parts[-1]}{where} with {flag} false or absent. "
        "The VCO uses an edge object that is present whatever its flag, so this "
        "edge runs with it and not with the profile's, though is_local reads "
        f"False. To inherit the profile's, send {inherit} "
        "(inherit()). To keep it, turn its flag on and change no value: "
        f"localize() does that, or send {keep}.",
    )


def _defaults_findings(
    payload: object,
) -> tuple[list[PlanWarning], list[tuple[str, object, tuple[str, ...]]], list[Any]]:
    """What the template's ``defaults`` say about each QoS segment of *payload*.

    Returns the ``defaults_not_template`` warnings, the segments with entries
    to repair as ``(name, segment ID, missing names)`` and those segments'
    entries, in step.
    """
    warnings: list[PlanWarning] = []
    repairs: list[tuple[str, object, tuple[str, ...]]] = []
    segments = payload.get("segments") if is_dict(payload) else None
    targets: list[Any] = []
    for entry in segments if is_list(segments) else []:
        if not is_dict(entry):
            continue
        name = _segment_name(cast("Mapping[str, Any]", entry))
        pairing = pair_defaults(entry.get("defaults", MISSING))
        if not pairing.missing:
            continue
        path = _defaults_path(name)
        if pairing.unknown or pairing.clash:
            items = cast("list[Any]", entry.get("defaults"))
            parts: list[str] = []
            if pairing.unknown:
                known = [
                    str(items[i].get("name", f"item {i}"))
                    if is_dict(items[i])
                    else f"item {i}"
                    for i in pairing.unknown
                ]
                parts.append(f"items the template does not know ({', '.join(known)})")
            if pairing.clash:
                parts.append(
                    "missing entries whose names it already holds "
                    f"({', '.join(pairing.clash)}), "
                    "which a repair would repeat"
                )
            warnings.append(
                PlanWarning(
                    "defaults_not_template",
                    path,
                    f"The defaults of segment {name!r} lack template entries "
                    f"({', '.join(pairing.missing)}), but the list has "
                    f"{' and '.join(parts)}. The list is left as it is: edit "
                    "it so that it holds the four template entries, then write "
                    "the module again.",
                )
            )
            continue
        repairs.append((name, segment_id_of(entry), pairing.missing))
        targets.append(entry)
    return warnings, repairs, targets


def _copy_of(current: object) -> VcoModel | None:
    """A copy of the data planned that shares nothing with it; None for a mapping.

    The plan keeps it to name items by (``ModulePlan.planned``): the caller
    goes on editing the data it gave.
    """
    return current.model_copy(deep=True) if isinstance(current, VcoModel) else None


def _plan_of_unread(
    module: ConfigurationModuleBase,
    current: object,
    level: ConfigContext | None,
    name: str,
) -> ModulePlan:
    """The plan of a module object that never carried data.

    Its data, whole, as an update.
    """
    payload = (
        wire_dump(current, level)
        if isinstance(current, VcoModel)
        else cast("dict[str, Any]", current)
    )
    model_type = type(current) if isinstance(current, VcoModel) else None
    drop_legacy_keys(payload, name)
    return ModulePlan(
        name=name,
        operation="update",
        data=payload,
        refs=None,
        changes=tuple(raw_changes({}, payload, model_type)),
        reconciled_segments=(),
        model=_document_model(model_type, module),
        planned=_copy_of(current),
    )


@dataclass(frozen=True)
class _Planned:
    """What the data of a plan is made from, and the payload so far."""

    payload: dict[str, Any]
    model_type: type[VcoModel] | None
    baseline: VcoModel | None
    ref_baseline: VcoModel | None


def _shown_paths(
    paths: Sequence[Path],
    models: tuple[VcoModel | None, VcoModel | None],
    documents: tuple[object, object],
    model_type: type[VcoModel] | None,
) -> list[Path]:
    """*paths*, of an edit from the data as read to the data as edited, as shown.

    Each path names an item as the changes of the edit do: by its key as read,
    or its position as read where that key does not name it alone. *models*
    are the data as read and as edited and *documents* the JSON the paths were
    found in, in that order. The items of each keyed list are paired as the
    changes pair them (``raw_changes``), so an item both have is shown as the
    data as edited names it, at its place there: a position as read is never
    printed against the list as edited (``ChangeNames``). With only one of the
    models, or neither, the fields are named by *model_type* and each item
    keeps the part it is written with.
    """
    read, edited = models
    if read is None or edited is None:
        return [named_path(path, model_type) for path in paths]
    paired: dict[Path, PairedList] = {}
    _ = raw_changes(*documents, model_type, lists=paired)
    names = ChangeNames(read, edited, paired)
    return [names.path(path) for path in paths]


def _planned_payload(
    module: ConfigurationModuleBase,
    current: object,
    level: ConfigContext | None,
    read: ReadData,
    name: str,
) -> _Planned:
    """The payload of *current* over the module as read.

    The rebase, or the mapping topped up. Raises ``LossyFieldError``.
    """
    extra, reconciled, planned_from = read.extra, read.reconciled, read.planned_from
    additions = module.additions if level is ConfigContext.PROFILE else ()

    baseline: VcoModel | None
    ref_baseline: VcoModel | None
    if isinstance(current, VcoModel):
        model_type = type(current)
        baseline = read.model(model_type)
        ref_baseline = baseline
        if additions:
            ref_baseline = _reparse(model_type, reconciled, module.raw_mode)
            if module.refs_loaded:
                fill_ref_only(ref_baseline, module.raw_refs)
        before = wire_dump(baseline, level)
        after = wire_dump(current, level)
        payload = cast(
            "dict[str, Any]",
            copy.deepcopy(
                rebase(
                    planned_from,
                    before,
                    _with_reconciled_segments(after, before, extra),
                    model_type,
                )
            ),
        )
        lossy = find_lossy_assignments(baseline, current, before, after, level)
        if lossy:
            shown = _shown_paths(
                lossy, (baseline, current), (before, after), model_type
            )
            # A flag is told by the path as found, and held as shown.
            flags = [
                named
                for path, named in zip(lossy, shown, strict=True)
                if is_override_flag(model_type, path)
            ]
            raise LossyFieldError(name, shown, flags)
    else:
        baseline = ref_baseline = None
        model_type = None
        topped_up = dict(cast("Mapping[str, Any]", current))
        if extra:  # only for an object, so *reconciled* is one
            topped_up = _with_reconciled_segments(
                topped_up, cast("dict[str, Any]", reconciled), extra
            )
        payload = copy.deepcopy(topped_up)
    return _Planned(payload, model_type, baseline, ref_baseline)


def _is_changed(
    payload: dict[str, Any], reconciled: object, ref_changes: tuple[RefChange, ...]
) -> bool:
    """Whether the plan writes anything.

    It does when the payload differs from the data as read with its reconciled
    segments, or a ref row does.
    """
    return not same_json(payload, reconciled) or bool(ref_changes)


def _check_fixed_lists(
    name: str,
    fixed_model: type[VcoModel] | None,
    planned_from: object,
    payload: dict[str, Any],
    models: tuple[VcoModel | None, VcoModel | None],
) -> None:
    """Raise ``FixedListError`` if *payload* changes a fixed part of a ``FixedList``.

    *models* are the data as read and as edited, where the plan has them: the
    places the error names are shown in them (``_shown_paths``).
    """
    if fixed_model is not None and not same_json(payload, planned_from):
        broken = fixed_list_violations(fixed_model, planned_from, payload)
        if broken:
            shown = _shown_paths(
                [path for path, _ in broken],
                models,
                (planned_from, payload),
                fixed_model,
            )
            raise FixedListError(
                name,
                [
                    (path, reason)
                    for path, (_, reason) in zip(shown, broken, strict=True)
                ],
            )


def _plan_level(
    module: ConfigurationModuleBase, current: object, level: ConfigContext | None
) -> ConfigContext | None:
    """*level*, else that of *current*, else that of *module*."""
    if level is None and isinstance(current, VcoModel):
        level = current.config_context
    if level is None:  # a mapping, or a model built by hand, has no level of its own
        level = _module_level(module)
    return level


def _check_profile_segments(
    name: str,
    level: ConfigContext | None,
    raw: object,
    payload: dict[str, Any],
    *,
    via_pipeline: bool,
) -> None:
    """The segment-set and hub-list checks of a profile module planned alone."""
    if level is ConfigContext.PROFILE and not via_pipeline:
        _check_segment_set(name, raw, payload)
        if name == "deviceSettings":
            _check_hub_lists(name, raw, payload)


@dataclass(frozen=True)
class _RefContext:
    """What the refs of an edit are derived with.

    The level its owners are read at, the resolvers of the identities it adds,
    and the hub services and segment object IDs of the profile's device
    settings.
    """

    level: ConfigContext | None
    resolvers: IdentityLookup | None
    hub_services: HubServiceTable | None
    segment_ids: dict[int, int] | None


def _ref_context(
    level: ConfigContext | None,
    resolvers: IdentityLookup | None,
    profile_device_settings: ConfigurationModuleBase | None,
) -> _RefContext:
    """*level* and *resolvers*, with the hub table of *profile_device_settings*."""
    hub_services: HubServiceTable | None = None
    segment_ids: dict[int, int] | None = None
    if profile_device_settings is not None:
        hub_refs: object = profile_device_settings.raw_refs
        hub_services = HubServiceTable.from_refs(hub_refs)
        segment_ids = segment_object_ids(hub_refs)
    return _RefContext(level, resolvers, hub_services, segment_ids)


def _planned_refs(
    module: ConfigurationModuleBase,
    current: object,
    ref_baseline: VcoModel | None,
    payload: dict[str, Any],
    context: _RefContext,
) -> DerivedRefs:
    """The refs that a write of *payload* sends, its ref changes and their warnings.

    Raises ``HubServiceNotFoundError`` for a QoS entry that names a hub and no
    service, and ``RefsNotLoadedError`` for an edit that moves an owner of a
    module read without its refs.
    """
    name = str(_attribute(module, "name"))
    if name == "QOS" and isinstance(current, VcoModel):
        unserved = missing_service_error(current, as_read=ref_baseline)
        if unserved is not None:
            raise unserved
    if module.refs_loaded:
        return derive_refs(
            module,
            ref_baseline,
            current if isinstance(current, VcoModel) else None,
            payload,
            level=context.level,
            resolvers=context.resolvers,
            hub_services=context.hub_services,
            segment_object_ids=context.segment_ids,
        )
    if ref_baseline is not None and isinstance(current, VcoModel):
        moved = changed_owner_paths(ref_baseline, current, context.level)
        if moved:
            raise RefsNotLoadedError(name, moved)
    return DerivedRefs(None, (), ())


@dataclass(frozen=True)
class _DefaultsRepair:
    """``plan_module``'s options for the template defaults a QoS segment lacks."""

    repair_defaults: bool
    conditional_backhaul: Mapping[int, bool] | None
    carried_repairs: Mapping[tuple[str, str], Mapping[str, Any]] | None


def _repaired_defaults(
    repair_targets: list[Any],
    repairs: list[tuple[str, object, tuple[str, ...]]],
    options: _DefaultsRepair,
    *,
    changed: bool,
) -> tuple[list[MissingDefaults], list[PlanWarning]]:
    """Add its missing template defaults to each of *repair_targets*, if written.

    Returns the ``missing_defaults`` of the plan and the ``defaults_repaired``
    warnings, in step.
    """
    repair_defaults = options.repair_defaults
    conditional_backhaul = options.conditional_backhaul
    carried_repairs = options.carried_repairs
    repaired = changed and repair_defaults
    missing_defaults: list[MissingDefaults] = []
    repair_warnings: list[PlanWarning] = []
    for entry, (segment_name, segment_id, names) in zip(
        repair_targets, repairs, strict=True
    ):
        if repaired:
            held = entry.get("defaults")
            entry["defaults"] = insert_defaults(
                held if is_list(held) else None,
                [
                    copy.deepcopy(dict(carried_repairs[(str(segment_id), n)]))
                    if carried_repairs is not None
                    and (str(segment_id), n) in carried_repairs
                    else repaired_entry(
                        n,
                        conditional_backhaul=conditional_backhaul.get(
                            cast("int", segment_id)
                        )
                        if conditional_backhaul is not None
                        else None,
                    )
                    for n in names
                ],
            )
        missing_defaults.append(
            MissingDefaults(segment_name, segment_id, names, repaired=repaired)
        )
        repair_warnings.append(
            PlanWarning(
                "defaults_repaired",
                _defaults_path(segment_name),
                f"The defaults of segment {segment_name!r} lack {', '.join(names)}, "
                "which every QoS segment of a profile holds. "
                + (
                    "This write adds them from the template."
                    if repaired
                    else "The repair is off (repair_defaults is false), so this "
                    "write leaves them out."
                    if not repair_defaults
                    else "This module has nothing else to write, so it is not "
                    "written; a later write of it adds them."
                ),
            )
        )
    return missing_defaults, repair_warnings


def _flag_off_warnings(
    module: ConfigurationModuleBase,
    model_type: type[VcoModel] | None,
    level: ConfigContext | None,
    payload: dict[str, Any],
    *,
    changed: bool,
) -> list[PlanWarning]:
    """The ``flag_off_in_use`` warnings of an edge module: of *payload*, or as read."""
    flag_off: list[PlanWarning] = []
    layered = _document_model(model_type, module)
    if (
        level is ConfigContext.EDGE
        and layered is not None
        and issubclass(layered, Layered)
    ):
        held = payload if changed else cast("Mapping[str, object]", module.raw_data)
        flag_off = [
            _flag_off_warning(found, layered)
            for found in unflagged_in_use_at(layered, held)
        ]
    return flag_off


def plan_module(  # noqa: PLR0913 (a public call: each option is a keyword its callers name)
    module: ConfigurationModuleBase,
    data: VcoModel | Mapping[str, object] | None = None,
    *,
    level: ConfigContext | None = None,
    profile: ConfigurationModuleBase | None = None,
    profile_device_settings: ConfigurationModuleBase | None = None,
    resolvers: IdentityLookup | None = None,
    via_pipeline: bool = False,
    repair_defaults: bool = True,
    conditional_backhaul: Mapping[int, bool] | None = None,
    carried_repairs: Mapping[tuple[str, str], Mapping[str, Any]] | None = None,
) -> ModulePlan:
    """Plan the write of *module*, with *data* (default ``module.data``) as its data.

    *level* defaults to the config level of *data*, and of *module* when *data*
    has none (a mapping, or a model built by hand). Give the *profile*'s module
    of the same name to reconcile the segments an edge module lacks (never at
    the profile level).

    At the profile level the module is planned against its raw data plus the
    entries added to it (``module.additions``): an added entry nobody edited
    is written as it was made and is no change, and the plan's ``changes`` are
    relative to it. The refs are not: they are compared with the module as
    read, so an added device settings entry adds its ``deviceSettings:segment``
    row. The segments of a profile are the same in its three modules, so a
    plan of one module alone raises ``SegmentSetError`` for a payload whose
    segments differ from the module as read, and ``HubListError`` for a device
    settings payload that adds a hub to, or removes one from, the hub, bridge
    or backhaul list of a segment (a hub in a list needs its role set on its
    service, which one write cannot do); *via_pipeline* (the pipeline plans
    the three together, which runs the rule that covers all three, and derives
    the role steps) turns both off.

    The refs are derived from *data* (see the module text): *resolvers* finds
    the ``enterpriseObjectId`` of an identity the edit adds, and a plan that
    adds none needs no resolver. Raises ``ResolverNotLoadedError`` (no
    resolver for it) and ``ResolutionError`` (the VCO does not know the
    identity) for a row it cannot build, and ``RefsNotLoadedError`` for an
    edit that needs the refs of a module read without them.
    Raises ``FixedListError`` for a payload that changes a fixed part of a
    ``FixedList`` (the QoS ``defaults``: only their actions can change),
    whatever made the change, relative to the module as read.
    A QoS module at the profile level whose segments lack template ``defaults``
    (see the module text) gets them when it is written, unless *repair_defaults*
    is false; the plan warns either way, and lists them in ``missing_defaults``.
    A repaired entry has no ``ruleLogicalId`` (the VCO makes one), and its
    ``action.allowConditionalBh`` is *conditional_backhaul*'s value for the
    segment (``vpn.conditionalBackhaul`` of its device settings), and the
    template action's, which has none, when that is None or lacks the
    segment. An entry *carried_repairs* gives for ``(str(segment ID), name)``
    is used as it is instead: a rebase puts back the entries planned with
    the mapping it does not have.
    Raises ``LossyFieldError`` if the caller assigned a value that cannot reach
    the written data (the default of a key that was absent when read).

    A mapping given as *data* is converted as the request would write it (a
    ``UUID`` or a ``datetime`` becomes its text), so the plan holds plain JSON
    that shares nothing with the caller's objects. A mapping has no owners to
    compare, so it changes no ref row; a ``device_settings`` or
    ``business_policy`` module with segments still sends its refs as read.
    """
    name = str(_attribute(module, "name"))
    current = data if data is not None else _attribute(module, "data")
    if isinstance(current, Mapping):
        current = _plain_json(cast("Mapping[str, object]", current))
    level = _plan_level(module, current, level)

    raw = module.raw_data
    if raw is MISSING:  # a module object that never carried data
        return _plan_of_unread(module, current, level, name)

    inherited = profile if level is not ConfigContext.PROFILE else None
    read = read_data(module, level=level, profile=profile)
    extra, reconciled, planned_from = read.extra, read.reconciled, read.planned_from
    additions = module.additions if level is ConfigContext.PROFILE else ()

    planned = _planned_payload(module, current, level, read, name)
    payload, model_type = planned.payload, planned.model_type

    _check_profile_segments(name, level, raw, payload, via_pipeline=via_pipeline)

    _check_fixed_lists(
        name,
        _document_model(model_type, module),
        planned_from,
        payload,
        (planned.baseline, current if isinstance(current, VcoModel) else None),
    )

    restored: list[dict[str, Any]] = []
    if inherited is not None:
        # A segment the caller deleted from the edge layer is the profile's again.
        restored = missing_segments(payload, inherited.raw_data, name)
        _add_segments(payload, restored)

    not_template: list[PlanWarning] = []
    repairs: list[tuple[str, object, tuple[str, ...]]] = []
    repair_targets: list[Any] = []
    if level is ConfigContext.PROFILE and name == "QOS":
        not_template, repairs, repair_targets = _defaults_findings(payload)

    context = _ref_context(level, resolvers, profile_device_settings)
    derived = _planned_refs(module, current, planned.ref_baseline, payload, context)
    derived_refs, ref_changes, warnings = (
        derived.refs,
        derived.changes,
        derived.warnings,
    )

    changed = _is_changed(payload, reconciled, ref_changes)
    if changed and not module.refs_loaded and sends_refs_always(module, payload):
        raise RefsNotLoadedError(name)
    operation: WriteOperation = (
        "none" if not changed else "insert" if module.is_new else "update"
    )
    legacy = legacy_key_paths(reconciled, name, level)
    if changed:  # never a write just to strip them
        drop_legacy_keys(payload, name)
    paired: dict[Path, PairedList] = {}
    changes = tuple(raw_changes(planned_from, payload, model_type, lists=paired))
    missing_defaults, repair_warnings = _repaired_defaults(
        repair_targets,
        repairs,
        _DefaultsRepair(repair_defaults, conditional_backhaul, carried_repairs),
        changed=changed,
    )
    flag_off = _flag_off_warnings(module, model_type, level, payload, changed=changed)
    in_payload = _segment_names(payload).keys()
    return ModulePlan(
        name=name,
        operation=operation,
        data=payload if changed else copy.deepcopy(cast("dict[str, Any]", raw)),
        refs=derived_refs if changed else None,
        changes=changes,
        reconciled_segments=tuple(
            _segment_name(entry) for entry in [*extra, *restored]
        ),
        legacy_keys=legacy,
        overrides_turned_on=_overrides_turned_on(changes, model_type),
        model=_document_model(model_type, module),
        ref_changes=ref_changes,
        warnings=(*warnings, *not_template, *repair_warnings, *flag_off),
        added_segments=tuple(
            a.name
            for a in additions
            if isinstance(a, AddedSegment) and a.segment_id in in_payload
        ),
        repair_defaults=repair_defaults,
        missing_defaults=tuple(missing_defaults),
        as_read=planned.baseline,
        planned=_copy_of(current),
        paired_lists=paired,
    )


_REBASE_CHANGED = (
    "the module changed on the VCO after a device settings write of this profile"
)
_REBASE_CLASH = f"{_REBASE_CHANGED}, at a path this save also changes; nothing was sent"
_REBASE_LIST = (
    f"{_REBASE_CHANGED}, in a list this save also changes, so its edits cannot be "
    "applied item by item; nothing was sent"
)


def _without_repairs(
    plan: ModulePlan, as_read: object
) -> tuple[dict[str, Any], dict[tuple[str, str], Mapping[str, Any]]]:
    """The payload of *plan* without its repaired ``defaults``, and those entries.

    The entries are by ``(str(segment ID), name)``.

    The repaired entries are not the caller's edits: a rebase carries the
    edits and puts the repairs back as they were planned (``carried_repairs``).
    A segment left with no entry has the ``defaults`` it had in *as_read*,
    absent or null.
    """
    data = copy.deepcopy(plan.data)
    carried: dict[tuple[str, str], Mapping[str, Any]] = {}
    segments = data.get("segments")
    read_segments: object = as_read.get("segments") if is_dict(as_read) else None
    for missing in plan.missing_defaults:
        if not missing.repaired:
            continue
        for entry in segments if is_list(segments) else []:
            if not (is_dict(entry) and segment_id_of(entry) == missing.segment_id):
                continue
            kept: list[object] = []
            for rule in cast("list[object]", entry.get("defaults", [])):
                name = rule.get("name") if is_dict(rule) else None
                if is_dict(rule) and name in missing.names:
                    carried[(str(missing.segment_id), cast("str", name))] = cast(
                        "dict[str, Any]", rule
                    )
                else:
                    kept.append(rule)
            if kept:
                entry["defaults"] = kept
                continue
            read = [
                e
                for e in (read_segments if is_list(read_segments) else [])
                if is_dict(e) and segment_id_of(e) == missing.segment_id
            ]
            if read and "defaults" in read[0]:
                entry["defaults"] = read[0]["defaults"]
            else:
                _ = entry.pop("defaults", None)
    return data, carried


def _segments_of(held: object) -> list[object]:
    """The entries of the ``segments`` list of *held*.

    None for data that has no such list.
    """
    segments = held.get("segments") if is_dict(held) else None
    return list(segments) if is_list(segments) else []


def _added_segments_held(
    additions: Sequence[SegmentAddition], held: object
) -> list[tuple[str, PlannedChange]]:
    """Each ``AddedSegment`` of *additions* that the segments of *held* hold.

    They are matched by ``segmentId``; each comes with the lost edit that is
    its entry, as stored there.
    """
    found: list[tuple[str, PlannedChange]] = []
    for addition in additions:
        if not isinstance(addition, AddedSegment):
            continue
        for entry in _segments_of(held):
            if segment_id_of(entry) == addition.segment_id:
                change = PlannedChange(
                    Path(("segments", Key(addition.name))),
                    MISSING,
                    copy.deepcopy(dict(addition.entry)),
                    copy.deepcopy(entry),
                )
                found.append((addition.name, change))
    return found


def _defaults_without_segment(
    additions: Sequence[SegmentAddition], held: object
) -> list[str]:
    """The names of the segments that an ``AddedDefaults`` of *additions* goes into.

    Only those the segments of *held* lack.
    """
    held_ids = {segment_id_of(entry) for entry in _segments_of(held)}
    added_ids = {a.segment_id for a in additions if isinstance(a, AddedSegment)}
    return [
        a.name
        for a in additions
        if isinstance(a, AddedDefaults)
        and a.segment_id not in held_ids
        and a.segment_id not in added_ids
    ]


def rebase_onto[M: ConfigurationModuleBase](
    module: M,
    plan: ModulePlan,
    fresh: ConfigurationModuleBase,
    *,
    resolvers: IdentityLookup | None = None,
    profile_device_settings: ConfigurationModuleBase | None = None,
) -> tuple[M, ModulePlan, tuple[ServerChange, ...]]:
    """*plan*, made for *module* as read, applied to *fresh*.

    *fresh* is the module as the VCO holds it now.

    Returns the rebased module, its plan and what changed under the caller.
    The module is of the class of *module*, with the raw snapshot, ``version``
    and ``refs_loaded`` of *fresh* and the data of *fresh* with the caller's
    edits (the plan's changes) applied, so that ``plan_module`` of it plans
    exactly those edits relative to *fresh*: the plan is that. At the profile
    level the edits are relative to the module plus its additions (R'), so
    they go onto *fresh* plus the same additions, the rebased module has them
    as its own, and the repaired ``defaults`` entries go back as planned
    (``carried_repairs``). Its operation is ``none`` when *fresh* holds every
    change already. The server changes are what differs between the payload
    and *fresh* outside the plan's changes, each marked ``merged``.

    A planned change whose path holds in *fresh* neither the value read nor
    the value planned is a clash: something else changed it too. So is a list
    whose items another writer added or removed, when the caller edits an item
    of it: the items cannot be matched, and the edit would replace the list
    whole. So is a segment the pipeline added to *module* (``additions``) that
    *fresh* holds already, which is checked first: its entry in *fresh* is the
    clash. Raises ``ConfigConflictError`` (not ``stated``, not ``sent``) for
    any of them, with *fresh* as its module, the planned changes *fresh* does
    not hold as the lost edits, and nothing sent.

    The ref rows are rebased with the data: the rebased module holds *fresh*
    as its raw data and refs, so its plan derives its refs again from the
    caller's edits against the refs *fresh* holds, not from the rows the
    original plan sent. A row the edits add that *fresh* holds already is not
    added twice, and a row the edits remove that *fresh* no longer holds is no
    clash. *resolvers* and *profile_device_settings* are what ``plan_module``
    takes to build the rows the edits add (a QoS rule's backhaul hub finds its
    service in the profile's device settings); the plan's ``ref_changes`` are
    those of the rebased plan.
    """
    if not isinstance(fresh, type(module)):
        raise TypeError(
            f"the module read is a {type(fresh).__name__}, "
            f"not a {type(module).__name__}"
        )
    additions = module.additions
    as_read = {} if module.raw_data is MISSING else module.raw_data
    held = fresh.raw_data
    model = data_model(module)

    def conflict(
        detail: str,
        found: ResponseCheck | None = None,
        *,
        lost_edits: Sequence[PlannedChange] | None = None,
    ) -> ConfigConflictError:
        found = ResponseCheck() if found is None else found
        return ConfigConflictError(
            fresh.id_,
            module.version or "",
            detail,
            stated=False,
            sent=False,
            module_name=plan.name,
            plan=plan,
            module=fresh,
            lost_edits=found.not_applied if lost_edits is None else lost_edits,
            applied=found.applied,
            left_out=found.left_out,
            server_changes=found.server_changes,
            stored_parts=found.stored_parts,
        )

    # What the module holds with the entries the pipeline added to it (R'): the
    # edits of the plan are relative to it, so the rebase works from it onto the
    # fresh data plus the same entries.
    if additions:
        clashes = _added_segments_held(additions, held)
        if clashes:
            names = ", ".join(repr(name) for name, _ in clashes)
            raise conflict(
                f"{_REBASE_CHANGED}: it now holds "
                f"{'segment' if len(clashes) == 1 else 'segments'} {names}, which "
                "this save adds; nothing was sent",
                lost_edits=tuple(change for _, change in clashes),
            )
        lacking = _defaults_without_segment(additions, held)
        if lacking:
            raise conflict(
                f"{_REBASE_CHANGED}: it no longer holds "
                f"{'segment' if len(lacking) == 1 else 'segments'} "
                f"{', '.join(repr(name) for name in lacking)}, which this save "
                "adds defaults to; nothing was sent"
            )
        held = with_additions(held, additions)
        as_read = with_additions(as_read, additions)
    planned_data, carried_repairs = _without_repairs(plan, as_read)
    found = check_response(
        as_read,
        planned_data,
        held,
        model,
        rewrites=MODULE_REWRITES.get(plan.name, Rewrites()),
    )
    if any(change.clash for change in found.not_applied):
        raise conflict(_REBASE_CLASH, found)
    rebased = fresh.with_data_parsed_from(
        rebase(held, as_read, planned_data, model), additions=additions
    )
    rebased_plan = plan_module(
        rebased,
        level=module.config_context,
        via_pipeline=True,
        carried_repairs=carried_repairs,
        repair_defaults=plan.repair_defaults,
        resolvers=resolvers,
        profile_device_settings=profile_device_settings,
    )
    planned = {change.path for change in plan.changes}
    if any(change.path not in planned for change in rebased_plan.changes):
        raise conflict(_REBASE_LIST, found)
    return (
        rebased,
        rebased_plan,
        tuple(replace(change, merged=True) for change in found.server_changes),
    )
