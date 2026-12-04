import copy
import dataclasses
import importlib
import inspect
import json
import pkgutil
import uuid
from collections.abc import Mapping
from typing import Any, cast, get_args, overload

import pytest
import pyvelo.client.models.configuration as configuration_models
import yaml
from pydantic import MISSING
from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.exceptions import (
    ConfigConflictError,
    LossyFieldError,
    RefsNotLoadedError,
)
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData
from pyvelo.client.models.configuration.firewall.rules import FirewallOutboundRule
from pyvelo.client.models.configuration.firewall.segment import FirewallSegment
from pyvelo.client.models.configuration.qos.root import ServiceRateLimit
from pyvelo.client.module_write import (
    ModulePlan,
    missing_segments,
    plan_module,
    rebase_onto,
    wire_dump,
    with_hub_rows,
)
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleBase,
    ConfigurationModuleList,
    DeviceSettingsConfigurationModule,
    FirewallConfigurationModule,
    GenericConfigurationModule,
    QosConfigurationModule,
    new_edge_module,
)
from pyvelo.core import ConfigContext, Owned, VcoModel, add, at, delete
from pyvelo.core.base import list_item_type
from pyvelo.core.fields import get_key_spec
from pyvelo.core.identity import (
    NetworkServiceIdentity,
    ResolverNotLoadedError,
    SegmentIdentity,
)
from pyvelo.core.layers import Edge, Profile, layer_for
from pyvelo.core.rebase import AddedItem, Key, Path
from pyvelo.testing import make_module_json
from refs_helpers import (
    DNS_A,
    DNS_B,
    PRIMARY,
    SEG0,
    SEG0_OBJECT,
    SEGMENT,
    copy_of_data,
    dns,
    ds_module,
    primary_provider_module,
    primary_provider_row,
    segment_entry,
    segment_row,
    service_row,
    table_registry,
    unset_provider_module,
    with_primary_provider,
)
from shown_paths import reached

EDGE = ConfigContext.EDGE


def desc(sid: int, name: str, **extra: object) -> dict[str, object]:
    return {
        "segmentId": sid,
        "name": name,
        "type": "REGULAR",
        "segmentLogicalId": f"00000000-0000-0000-0000-{sid:012d}",
        **extra,
    }


EDGE_RAW: dict[str, Any] = {
    "segments": [
        {"segment": desc(0, "Global Segment"), "outbound": [], "futureKey": 1}
    ],
    "syslog_forwarding": False,
    "firewall_logging_enabled": False,
    "futureTopLevel": [1, 2.5, None],
}
PROFILE_RAW: dict[str, Any] = {
    "firewall_enabled": True,
    "segments": [
        {
            "segment": desc(0, "Global Segment"),
            "outbound": [
                {"name": "allow-all", "match": {}, "action": {"allow_or_deny": "allow"}}
            ],
        },
        {"segment": desc(2, "Guest", vendorKey="x"), "outbound": []},
    ],
}


@overload
def fw(
    raw: dict[str, Any], *, layer: type[Edge], module_id: int = ...
) -> FirewallConfigurationModule[Edge]: ...
@overload
def fw(
    raw: dict[str, Any], *, layer: type[Profile], module_id: int = ...
) -> FirewallConfigurationModule[Profile]: ...
def fw(
    raw: dict[str, Any], *, layer: type[Edge] | type[Profile], module_id: int = 1
) -> FirewallConfigurationModule[Edge] | FirewallConfigurationModule[Profile]:
    """A firewall module of the layer *layer*, read with *raw* as its data."""
    row = make_module_json("firewall", copy.deepcopy(raw), module_id=module_id)
    if layer is Edge:
        return FirewallConfigurationModule[Edge].model_validate(row)
    return FirewallConfigurationModule[Profile].model_validate(row)


def rule(name: str) -> FirewallOutboundRule:
    return FirewallOutboundRule.model_validate(
        {"name": name, "action": {"allow_or_deny": "deny"}, "match": {}}
    )


def test_no_edit_plans_nothing_and_keeps_raw() -> None:
    plan = plan_module(fw(EDGE_RAW, layer=Edge), level=EDGE)
    assert (plan.operation, plan.data, plan.changes, plan.refs) == (
        "none",
        EDGE_RAW,
        (),
        None,
    )


def test_unrelated_edit_leaves_inherited_keys_absent_and_local_false_present() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    mod.data.firewall_enabled.set_local(False)
    plan = plan_module(mod, level=EDGE)
    assert plan.operation == "update"
    assert plan.data == {**EDGE_RAW, "firewall_enabled": False}
    assert [(c.path, c.before, c.after) for c in plan.changes] == [
        ("firewall_enabled", MISSING, False)
    ]


def test_edit_is_written_to_the_snake_case_key_as_read() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    mod.data.firewall_logging_enabled.set_local(True)
    plan = plan_module(mod, level=EDGE)
    assert plan.data["firewall_logging_enabled"] is True
    assert "firewallLoggingEnabled" not in plan.data


def test_the_logging_flag_is_written_in_snake_case_where_the_key_was_absent() -> None:
    raw: dict[str, Any] = {
        "firewall_enabled": True,
        "segments": [{"segment": desc(0, "Global Segment"), "outbound": []}],
    }
    mod = fw(raw, layer=Profile)
    mod.data.firewall_logging_enabled = True
    mod.data.segments[0].firewall_logging_enabled = True
    plan = plan_module(mod, level=ConfigContext.PROFILE)
    assert plan.data["firewall_logging_enabled"] is True
    assert plan.data["segments"][0]["firewall_logging_enabled"] is True
    assert "firewallLoggingEnabled" not in plan.data
    assert "firewallLoggingEnabled" not in plan.data["segments"][0]
    assert sorted(str(c.path) for c in plan.changes) == [
        "firewall_logging_enabled",
        'segments["Global Segment"].firewall_logging_enabled',
    ]


def test_the_logging_flag_dumps_in_snake_case() -> None:
    for data in (
        FirewallData[Edge](firewall_logging_enabled=Owned(False)),
        FirewallData[Profile](firewall_logging_enabled=False),
    ):
        assert data.model_dump(by_alias=True)["firewall_logging_enabled"] is False
    segment = FirewallSegment[Edge].model_validate(
        {"segment": desc(0, "Global Segment"), "firewall_logging_enabled": True}
    )
    dumped = segment.model_dump(by_alias=True, mode="json")
    assert dumped["firewall_logging_enabled"] is True


def test_inserted_rules_keep_order_and_unknown_segment_keys() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    seg = mod.data.segments[0]
    seg.outbound.insert(0, rule("b"))
    seg.outbound.insert(0, rule("a"))
    plan = plan_module(mod, level=EDGE)
    out = plan.data["segments"][0]
    assert [r["name"] for r in out["outbound"]] == ["a", "b"]
    assert out["futureKey"] == 1
    assert plan.data["futureTopLevel"] == [1, 2.5, None]


def test_lossy_assignment_raises() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    mod.data.inbound = []  # absent in raw, equals the model default
    with pytest.raises(LossyFieldError, match="inbound") as exc:
        plan_module(mod, level=EDGE)
    assert exc.value.fields == ["inbound"]


def test_a_profile_assigns_the_display_default_of_an_inheritable_and_it_is_written() -> (  # noqa: E501 (a test's name)
    None
):
    # An Inheritable field of a profile has a display default, not a model
    # default: assigning that value stores it, where an unconverted field
    # would raise LossyFieldError.
    mod = fw({"segments": []}, layer=Profile)
    mod.data.atp_enabled = False
    plan = plan_module(mod, level=ConfigContext.PROFILE)
    assert plan.data == {"segments": [], "atp_enabled": False}
    assert [str(c.path) for c in plan.changes] == ["atp_enabled"]


def test_reconciliation_rides_along_with_a_write() -> None:
    mod, profile = fw(EDGE_RAW, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    mod.data.firewall_enabled.set_local(False)
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.reconciled_segments == ("Guest",)
    assert plan.data["segments"][0] == EDGE_RAW["segments"][0]
    assert plan.data["segments"][1] == {
        "segment": desc(2, "Guest", vendorKey="x"),
        "outbound": [],
    }
    assert [c.path for c in plan.changes] == ["firewall_enabled"]


def test_no_edit_does_not_write_just_to_reconcile() -> None:
    plan = plan_module(
        fw(EDGE_RAW, layer=Edge),
        level=EDGE,
        profile=fw(PROFILE_RAW, module_id=2, layer=Profile),
    )
    assert (plan.operation, plan.data, plan.reconciled_segments) == (
        "none",
        EDGE_RAW,
        ("Guest",),
    )


def _global_entry(**descriptor: object) -> dict[str, Any]:
    """The edge's Global Segment entry, its descriptor changed by *descriptor*."""
    segment = {**desc(0, "Global Segment"), **descriptor}
    if segment["segmentId"] is None:
        del segment["segmentId"]
    return {"segment": segment, "outbound": [], "futureKey": 1}


@pytest.mark.parametrize(
    ("segment_id", "reconciled"),
    [("0", ("Guest",)), (None, ()), (0.0, ("Guest",))],
)
def test_no_edit_writes_nothing_whatever_form_the_segment_id_has(
    segment_id: object, reconciled: tuple[str, ...]
) -> None:
    raw = {**EDGE_RAW, "segments": [_global_entry(segmentId=segment_id)]}
    plan = plan_module(
        fw(raw, layer=Edge),
        level=EDGE,
        profile=fw(PROFILE_RAW, module_id=2, layer=Profile),
    )
    assert (plan.operation, plan.data, plan.changes, plan.reconciled_segments) == (
        "none",
        raw,
        (),
        reconciled,
    )


def test_an_edit_keeps_an_entry_whose_segment_id_is_text_as_read() -> None:
    entry = _global_entry(segmentId="0")
    mod = fw({**EDGE_RAW, "segments": [entry]}, layer=Edge)
    _ = mod.data.merge_patch({"syslog_forwarding": True})
    plan = plan_module(
        mod, level=EDGE, profile=fw(PROFILE_RAW, module_id=2, layer=Profile)
    )
    assert [str(c.path) for c in plan.changes] == ["syslog_forwarding"]
    assert plan.data["segments"] == [
        entry,
        {"segment": desc(2, "Guest", vendorKey="x"), "outbound": []},
    ]


def test_missing_segments_reads_an_id_as_the_model_does() -> None:
    prof = {
        "segments": [
            {"segment": desc(0, "Global Segment")},
            {"segment": desc(2, "Guest")},
        ]
    }
    text = {"segments": [{"segment": {**desc(0, "Global Segment"), "segmentId": "0"}}]}
    assert missing_segments(text, prof, "firewall") == [
        {"segment": desc(2, "Guest"), "outbound": []}
    ]
    no_id = {"segments": [{"segment": {"name": "Global Segment"}}]}
    assert missing_segments(no_id, prof, "firewall") == []


def test_edge_only_segment_is_kept_and_profile_level_never_reconciles() -> None:
    raw = copy.deepcopy(EDGE_RAW)
    raw["segments"].append({"segment": desc(9, "EdgeOnly"), "outbound": []})
    mod = fw(raw, layer=Edge)
    mod.data.firewall_enabled.set_local(False)
    plan = plan_module(
        mod, level=EDGE, profile=fw(PROFILE_RAW, module_id=2, layer=Profile)
    )
    assert [s["segment"]["name"] for s in plan.data["segments"]] == [
        "Global Segment",
        "EdgeOnly",
        "Guest",
    ]
    prof = fw(PROFILE_RAW, layer=Profile)
    prof.data.firewall_enabled = False
    assert (
        plan_module(
            prof, level=ConfigContext.PROFILE, profile=fw(PROFILE_RAW, layer=Profile)
        ).reconciled_segments
        == ()
    )


def guest_rule() -> dict[str, Any]:
    return {"name": "g", "match": {}, "action": {"allow_or_deny": "allow"}}


def test_deleting_an_edge_segment_the_profile_has_leaves_its_placeholder() -> None:
    raw = copy.deepcopy(EDGE_RAW)
    raw["segments"].append({"segment": desc(2, "Guest"), "outbound": [guest_rule()]})
    mod, profile = fw(raw, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    del mod.data.segments[1]
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.operation == "update"
    assert plan.data["segments"] == [
        raw["segments"][0],
        {"segment": desc(2, "Guest", vendorKey="x"), "outbound": []},
    ]
    assert plan.reconciled_segments == ("Guest",)


def test_deleting_a_segment_that_is_only_a_placeholder_is_no_change() -> None:
    raw = copy.deepcopy(EDGE_RAW)
    raw["segments"].append(missing_segments(EDGE_RAW, PROFILE_RAW, "firewall")[0])
    mod, profile = fw(raw, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    del mod.data.segments[1]
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert (plan.operation, plan.data) == ("none", raw)


def test_edit_inside_a_missing_segment_is_relative_to_its_placeholder() -> None:
    mod, profile = fw(EDGE_RAW, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    guest = type(mod.data.segments[0]).model_validate(
        {"segment": desc(2, "Guest", vendorKey="x"), "outbound": []}
    )
    guest.outbound.append(rule("block"))
    mod.data.segments.append(guest)
    plan = plan_module(mod, level=EDGE, profile=profile)
    written = plan.data["segments"][1]
    assert written["segment"] == desc(2, "Guest", vendorKey="x")
    assert [r["name"] for r in written["outbound"]] == ["block"]
    assert set(written) == {"segment", "outbound"}


def test_insert_from_an_empty_layer_has_only_local_content_plus_placeholders() -> None:
    mod = new_edge_module(ConfigurationModuleName.FIREWALL, 10)
    assert isinstance(mod, FirewallConfigurationModule)
    profile = fw(PROFILE_RAW, module_id=2, layer=Profile)
    assert plan_module(mod, level=EDGE, profile=profile).operation == "none"
    mod.data.firewall_enabled.set_local(False)
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.operation == "insert"
    assert plan.data == {
        "segments": [
            {"segment": desc(0, "Global Segment"), "outbound": []},
            {"segment": desc(2, "Guest", vendorKey="x"), "outbound": []},
        ],
        "firewall_enabled": False,
    }


def test_placeholders_per_module() -> None:
    prof = {
        "segments": [
            {
                "segment": desc(2, "Guest"),
                "rules": [{"name": "p"}],
                "routes": {
                    "static": [{"destination": "192.0.2.0"}],
                    "staticV6": [{"destination": "2001:db8::"}],
                },
            }
        ]
    }
    assert missing_segments({"segments": []}, prof, "QOS") == [
        {"segment": desc(2, "Guest"), "rules": []}
    ]
    assert missing_segments({"segments": []}, prof, "deviceSettings") == [
        {"segment": desc(2, "Guest"), "routes": {"static": []}}
    ]
    assert missing_segments({"segments": []}, prof, "WAN") == []


def test_reconcile_tolerates_malformed_segments() -> None:
    prof = {
        "segments": [
            {"segment": desc(2, "Guest")},
            {"segment": {"name": "no id"}},
            "junk",
            {},
        ]
    }
    assert missing_segments({}, prof, "firewall") == [
        {"segment": desc(2, "Guest"), "outbound": []}
    ]
    assert missing_segments({"segments": None}, {"segments": None}, "firewall") == []
    edge = {"segments": [{"segment": desc(2, "Renamed")}, {"no": "segment"}]}
    assert missing_segments(edge, prof, "firewall") == []


def test_unparseable_shapes_do_not_cause_a_write() -> None:
    # A null is kept as stored and is not local; DefaultingScalar turns the
    # other into False on parse.
    raw = {"segments": [], "syslog_forwarding": None, "atp_enabled": "not-a-bool"}
    mod = fw(raw, layer=Edge)
    assert mod.data.syslog_forwarding.stored is None
    assert mod.data.syslog_forwarding.is_local is False
    assert mod.data.atp_enabled.stored is False
    plan = plan_module(mod, level=EDGE)
    assert (plan.operation, plan.data) == ("none", raw)


def test_untyped_module_plans_none() -> None:
    mod = GenericConfigurationModule.model_validate(
        make_module_json("analyticsSettings", {"a": [1]})
    )
    assert plan_module(mod).operation == "none"
    mod.data["a"].append(2)
    assert plan_module(mod).data == {"a": [1, 2]}


def test_refs_are_sent_only_with_a_ref_change_or_segments_and_then_whole() -> None:
    raw_refs: dict[str, Any] = {"x": [1], "y": 2}
    bare = QosConfigurationModule[Edge].model_validate(
        make_module_json("QOS", {"segments": []}, refs=raw_refs)
    )
    assert plan_module(bare, level=EDGE).refs is None
    bare.data.service_rate_limit.set_local(ServiceRateLimit(input_type="percent"))
    assert plan_module(bare, level=EDGE).refs is None  # no segments: none sent

    segmented = QosConfigurationModule[Edge].model_validate(
        make_module_json(
            "QOS", {"segments": [{"segment": desc(0, "Global Segment")}]}, refs=raw_refs
        )
    )
    assert plan_module(segmented, level=EDGE).refs is None  # nothing to write
    segmented.data.service_rate_limit.set_local(ServiceRateLimit(input_type="percent"))
    plan = plan_module(segmented, level=EDGE)
    assert (plan.operation, plan.refs) == ("update", raw_refs)
    assert plan.refs is not raw_refs


def test_explicit_data_argument_leaves_module_data_out_of_it() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    data = mod.mutable_data()
    data.firewall_enabled.set_local(False)
    assert plan_module(mod, data, level=EDGE).data["firewall_enabled"] is False
    assert plan_module(mod, level=EDGE).operation == "none"


def test_render() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    mod.data.firewall_enabled.set_local(False)
    mod.data.syslog_forwarding.set_local(True)
    text = plan_module(
        mod, level=EDGE, profile=fw(PROFILE_RAW, module_id=2, layer=Profile)
    ).render()
    assert text.splitlines() == [
        "firewall: update",
        "  ~ syslog_forwarding: false -> true",
        "  + firewall_enabled: false",
        "  reconciled segments: Guest",
    ]


def test_change_paths_quote_keys_with_special_characters() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    mod.data.segments[0].outbound.append(rule("b"))
    plan = plan_module(mod, level=EDGE)
    (change,) = plan.changes
    assert change.path.parts == (
        "segments",
        Key("Global Segment"),
        "outbound",
        Key("b"),
    )
    assert change.path == 'segments["Global Segment"].outbound[b]'
    assert (
        plan.render()
        .splitlines()[1]
        .startswith('  + segments["Global Segment"].outbound[b] (first): ')
    )


def raw_rule(name: str) -> dict[str, Any]:
    return {"name": name, "match": {}, "action": {"allow_or_deny": "allow"}}


RULES_RAW: dict[str, Any] = {
    **EDGE_RAW,
    "segments": [
        {
            "segment": desc(0, "Global Segment"),
            "outbound": [raw_rule("a"), raw_rule("b"), raw_rule("c")],
        }
    ],
}
OUTBOUND = 'segments["Global Segment"].outbound'


def test_render_shows_where_an_added_rule_goes() -> None:
    first, last = fw(RULES_RAW, layer=Edge), fw(RULES_RAW, layer=Edge)
    first.data.segments[0].outbound.insert(0, rule("x"))
    last.data.segments[0].outbound.append(rule("x"))
    at_first = plan_module(first, level=EDGE).render().splitlines()
    at_last = plan_module(last, level=EDGE).render().splitlines()
    assert at_first[1].startswith(f'  + {OUTBOUND}[x] (first): {{"action": ')
    assert at_last[1].startswith(f'  + {OUTBOUND}[x] (after c): {{"action": ')
    assert at_first[1].endswith("…")
    assert len(at_first[1]) < 150


def test_render_of_a_move_is_one_short_line_beside_the_edit() -> None:
    mod = fw(RULES_RAW, layer=Edge)
    rules = mod.data.segments[0].outbound
    rules.insert(0, rules.pop())
    rules[1].logging_enabled = True
    assert plan_module(mod, level=EDGE).render().splitlines() == [
        "firewall: update",
        f"  + {OUTBOUND}[a].logging_enabled: true",
        f"  ~ {OUTBOUND}: order: c first",
    ]


def test_render_names_five_moves_and_counts_the_rest() -> None:
    raw = copy.deepcopy(RULES_RAW)
    raw["segments"][0]["outbound"] = [raw_rule(f"r{n}") for n in range(9)]
    mod = fw(raw, layer=Edge)
    mod.data.segments[0].outbound.reverse()
    assert plan_module(mod, level=EDGE).render().splitlines()[1] == (
        f"  ~ {OUTBOUND}: order: r8 first; r7 after r8; r6 after r7; r5 after r6; "
        "r4 after r5; and 3 more"
    )


def test_render_cuts_two_long_values_where_they_differ() -> None:
    old, new = list(range(60)), [*range(55), 99, *range(56, 60)]
    mod = fw({**EDGE_RAW, "futureTopLevel": old}, layer=Edge)
    plan = plan_module(mod, {**EDGE_RAW, "futureTopLevel": new}, level=EDGE)
    assert plan.render().splitlines() == [
        "firewall: update",
        (
            "  ~ futureTopLevel: …50, 51, 52, 53, 54, 55, 56, 57, 58, 59] "
            "-> …50, 51, 52, 53, 54, 99, 56, 57, 58, 59]"
        ),
    ]


def test_lossy_error_carries_structured_paths() -> None:
    raw = copy.deepcopy(EDGE_RAW)
    raw["segments"][0]["outbound"] = [
        {"name": "r1", "action": {"allow_or_deny": "allow"}, "match": {}}
    ]
    mod = fw(raw, layer=Edge)
    mod.data.segments[0].outbound[
        0
    ].logging_enabled = False  # absent in raw, the default
    with pytest.raises(LossyFieldError) as exc:
        plan_module(mod, level=EDGE)
    parts = (
        "segments",
        Key("Global Segment"),
        "outbound",
        Key("r1"),
        "logging_enabled",
    )
    assert [p.parts for p in exc.value.paths] == [parts]
    assert exc.value.fields == [
        'segments["Global Segment"].outbound[r1].logging_enabled'
    ]
    assert str(exc.value).startswith(
        "firewall: a save cannot write these edits: "
        'segments["Global Segment"].outbound[r1].logging_enabled. '
    )


# --- behaviour the cases above do not pin ----------------------------------


async def test_unknown_ref_names_are_kept_in_the_refs_sent() -> None:
    module = primary_provider_module({"unknownRef": {"k": 1}})
    current = module.data.model_copy(deep=True)
    current = with_primary_provider(current, uuid.UUID(DNS_B))
    plan = plan_module(
        module, current, resolvers=await table_registry(DNS_B_IDENTITY, SEG0_IDENTITY)
    )
    assert plan.refs is not None
    assert plan.refs["unknownRef"] == {"k": 1}


async def test_a_module_that_had_no_refs_gets_only_the_new_row() -> None:
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))], MISSING
    )
    assert module.raw_refs is MISSING
    current = module.data.model_copy(deep=True)
    current = with_primary_provider(current, uuid.UUID(DNS_A))
    plan = plan_module(
        module, current, resolvers=await table_registry(DNS_A_IDENTITY, SEG0_IDENTITY)
    )
    assert plan.refs is not None
    assert list(plan.refs) == [PRIMARY]
    (change,) = plan.ref_changes
    assert plan.refs[PRIMARY] == [change.row]


def test_module_that_never_carried_data_sends_the_whole_dump() -> None:
    mod = FirewallConfigurationModule[Edge].model_construct(
        name="firewall", data=FirewallData[Edge](segments=[], firewall_enabled=False)
    )
    assert mod.raw_data is MISSING
    plan = plan_module(mod, level=EDGE)
    assert plan.operation == "update"
    assert plan.data == mod.data.model_dump(
        mode="json", by_alias=True, context={"config_level": EDGE}
    )
    assert plan.data["firewall_enabled"] is False
    assert plan.reconciled_segments == ()
    assert plan.changes[0].path == "firewall_enabled"


def test_a_module_without_a_segments_key_gets_one_for_reconciliation() -> None:
    mod = fw({}, layer=Edge)
    profile = fw(PROFILE_RAW, module_id=2, layer=Profile)
    assert plan_module(mod, level=EDGE, profile=profile).operation == "none"
    mod.data.firewall_enabled.set_local(False)
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.data == {
        "segments": [
            {"segment": desc(0, "Global Segment"), "outbound": []},
            {"segment": desc(2, "Guest", vendorKey="x"), "outbound": []},
        ],
        "firewall_enabled": False,
    }
    assert plan.reconciled_segments == ("Global Segment", "Guest")


def test_a_profile_that_repeats_a_segment_id_reconciles_it_once() -> None:
    prof = {"segments": [{"segment": desc(2, "A")}, {"segment": desc(2, "A")}]}
    assert missing_segments({}, prof, "firewall") == [
        {"segment": desc(2, "A"), "outbound": []}
    ]


def test_edge_segments_that_are_not_a_list_are_left_alone() -> None:
    prof = {"segments": [{"segment": desc(2, "A")}]}
    assert missing_segments({"segments": 5}, prof, "firewall") == []


def test_json_mode_module_plans_none_and_then_only_the_edit() -> None:
    raw = {"segments": [], "syslog_forwarding": None, "futureKey": [1]}
    rows = [make_module_json("firewall", copy.deepcopy(raw))]
    mod = ConfigurationModuleList[Edge].model_validate_json(json.dumps(rows)).root[0]
    assert mod.raw_mode == "json"
    assert isinstance(mod, FirewallConfigurationModule)
    plan = plan_module(mod, level=EDGE)
    assert (plan.operation, plan.data) == ("none", raw)
    mod.data.syslog_forwarding.set_local(True)
    plan = plan_module(mod, level=EDGE)
    assert plan.data == {**raw, "syslog_forwarding": True}


def test_plan_data_does_not_alias_the_module_snapshot() -> None:
    mod = fw(EDGE_RAW, layer=Edge)
    plan = plan_module(mod, level=EDGE)
    plan.data["segments"].clear()
    assert mod.raw_data == EDGE_RAW


# --- reconciliation with a plain dict as the data --------------------------


def test_dict_data_with_no_edit_does_not_write_just_to_reconcile() -> None:
    mod, profile = fw(EDGE_RAW, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    plan = plan_module(mod, copy.deepcopy(EDGE_RAW), level=EDGE, profile=profile)
    assert (plan.operation, plan.data, plan.changes) == ("none", EDGE_RAW, ())
    assert plan.reconciled_segments == ("Guest",)


def test_dict_data_edit_carries_the_reconciled_segments_along() -> None:
    mod, profile = fw(EDGE_RAW, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    data = copy.deepcopy(EDGE_RAW)
    data["firewall_enabled"] = False
    plan = plan_module(mod, data, level=EDGE, profile=profile)
    assert plan.operation == "update"
    assert plan.data == {
        **EDGE_RAW,
        "firewall_enabled": False,
        "segments": [
            EDGE_RAW["segments"][0],
            {"segment": desc(2, "Guest", vendorKey="x"), "outbound": []},
        ],
    }
    assert [c.path for c in plan.changes] == ["firewall_enabled"]
    assert plan.reconciled_segments == ("Guest",)
    assert plan.render().splitlines() == [
        "firewall: update",
        "  + firewall_enabled: false",
        "  reconciled segments: Guest",
    ]


def test_dict_data_without_a_segments_list_gets_the_reconciled_segments() -> None:
    mod, profile = fw({}, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    assert plan_module(mod, {}, level=EDGE, profile=profile).operation == "none"
    plan = plan_module(mod, {"firewall_enabled": False}, level=EDGE, profile=profile)
    assert [s["segment"]["name"] for s in plan.data["segments"]] == [
        "Global Segment",
        "Guest",
    ]
    assert [c.path for c in plan.changes] == ["firewall_enabled"]


def test_dict_data_keeps_its_own_version_of_a_reconciled_segment() -> None:
    mod, profile = fw(EDGE_RAW, layer=Edge), fw(PROFILE_RAW, module_id=2, layer=Profile)
    data = copy.deepcopy(EDGE_RAW)
    guest = {"segment": desc(2, "Guest", vendorKey="x"), "outbound": [{"name": "b"}]}
    data["segments"].append(guest)
    plan = plan_module(mod, data, level=EDGE, profile=profile)
    assert plan.data["segments"][1] == guest
    assert len(plan.data["segments"]) == 2


# --- where the reconciled segments are written ------------------------------

THREE_SEGMENTS_RAW: dict[str, Any] = {
    "segments": [
        {"segment": desc(0, "Global Segment"), "outbound": []},
        {"segment": desc(2, "Guest"), "outbound": []},
        {"segment": desc(3, "Voice"), "outbound": []},
    ]
}


def bound(
    raw: dict[str, Any], profile_raw: dict[str, Any]
) -> tuple[FirewallConfigurationModule[Edge], FirewallConfigurationModule[Profile]]:
    """An edge module of *raw*, and the profile module it is bound to.

    The profile module is of *profile_raw*.
    """
    mod, profile = fw(raw, layer=Edge), fw(profile_raw, module_id=2, layer=Profile)
    mod.data.bind_profile(profile.raw_data)
    return mod, profile


def segment_names(data: dict[str, Any]) -> list[str]:
    return [s["segment"]["name"] for s in data["segments"]]


def test_a_placeholder_for_a_later_profile_segment_plans_nothing() -> None:
    for looked_up in (["Voice"], ["Voice", "Guest"], ["Guest", "Voice"]):
        mod, profile = bound(EDGE_RAW, THREE_SEGMENTS_RAW)
        for name in looked_up:
            assert mod.data.segment(name).outbound == []
        plan = plan_module(mod, level=EDGE, profile=profile)
        assert (plan.operation, plan.data, plan.changes) == ("none", EDGE_RAW, ())
        assert plan.reconciled_segments == ("Guest", "Voice")


def test_an_edit_in_a_later_missing_segment_is_planned_at_the_item() -> None:
    mod, profile = bound(EDGE_RAW, THREE_SEGMENTS_RAW)
    mod.data.segment("Voice").outbound.append(rule("block"))
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.operation == "update"
    assert [str(c.path) for c in plan.changes] == ["segments[Voice].outbound[block]"]
    assert segment_names(plan.data) == ["Global Segment", "Guest", "Voice"]
    assert plan.data["segments"][0] == EDGE_RAW["segments"][0]
    assert plan.data["segments"][1] == THREE_SEGMENTS_RAW["segments"][1]


def test_a_created_module_has_its_segments_in_the_profiles_order() -> None:
    mod = new_edge_module(ConfigurationModuleName.FIREWALL, 10)
    assert isinstance(mod, FirewallConfigurationModule)
    profile = fw(PROFILE_RAW, module_id=2, layer=Profile)
    mod.data.bind_profile(profile.raw_data)
    guest = mod.data.segment("Guest")  # the model now holds Guest alone
    assert plan_module(mod, level=EDGE, profile=profile).operation == "none"
    guest.outbound.append(rule("tmp"))
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.operation == "insert"
    assert [str(c.path) for c in plan.changes] == ["segments[Guest].outbound[tmp]"]
    assert segment_names(plan.data) == ["Global Segment", "Guest"]
    del guest.outbound[0]
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert (plan.operation, plan.changes) == ("none", ())


def test_the_order_of_the_edges_own_segments_is_the_callers() -> None:
    raw = copy.deepcopy(EDGE_RAW)
    raw["segments"].append({"segment": desc(9, "Branch"), "outbound": []})
    mod, profile = bound(raw, THREE_SEGMENTS_RAW)
    _ = mod.data.segment("Voice")
    mod.data.segments.reverse()  # Voice, Branch, Global Segment
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.operation == "update"
    assert segment_names(plan.data) == ["Branch", "Global Segment", "Guest", "Voice"]


def test_a_reconciled_segment_is_written_after_the_edges_own_wherever_the_model_has_it() -> (  # noqa: E501 (a test's name)
    None
):
    mod, profile = bound(EDGE_RAW, PROFILE_RAW)
    _ = mod.data.segment("Guest")
    mod.data.segments.reverse()  # Guest, Global Segment
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert (plan.operation, plan.data) == ("none", EDGE_RAW)


def test_dict_data_with_its_reconciled_segments_in_another_order_plans_nothing() -> (
    None
):
    mod, profile = (
        fw(EDGE_RAW, layer=Edge),
        fw(THREE_SEGMENTS_RAW, module_id=2, layer=Profile),
    )
    data = copy.deepcopy(EDGE_RAW)
    data["segments"].append(copy.deepcopy(THREE_SEGMENTS_RAW["segments"][2]))
    plan = plan_module(mod, data, level=EDGE, profile=profile)
    assert (plan.operation, plan.data, plan.changes) == ("none", EDGE_RAW, ())


# --- levels at which a field is not part of the wire form ------------------

PROFILE = ConfigContext.PROFILE


def ds(raw: dict[str, Any], *, module_id: int = 1) -> DeviceSettingsConfigurationModule:
    return DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", copy.deepcopy(raw), module_id=module_id)
    )


DS_RAW: dict[str, Any] = {
    "lan": {"networks": [], "interfaces": []},
    "segments": [{"segment": desc(0, "Global Segment")}],
}


def test_profile_outbound_patch_is_saved_as_the_rule_alone() -> None:
    mod = fw(PROFILE_RAW, module_id=2, layer=Profile)
    _ = mod.data.for_profile()
    _ = mod.data.merge_patch(
        {
            "segments": {
                "Global Segment": {
                    "outbound": {
                        "block": add({"action": {"allow_or_deny": "deny"}, "match": {}})
                    }
                }
            }
        }
    )
    plan = plan_module(mod, level=PROFILE)
    assert plan.operation == "update"
    assert [c.path for c in plan.changes] == [
        'segments["Global Segment"].outbound[block]'
    ]
    assert "outboundOverride" not in plan.data["segments"][0]


def test_profile_ntp_patch_is_saved() -> None:
    mod = ds({**DS_RAW, "ntp": {"enabled": False, "servers": []}})
    _ = mod.data.for_profile()
    _ = mod.data.merge_patch({"ntp": {"enabled": True}})
    plan = plan_module(mod, level=PROFILE)  # merge_patch set ntp.override
    assert [c.path for c in plan.changes] == ["ntp.enabled"]
    assert "override" not in plan.data["ntp"]


def test_edge_edit_to_a_section_the_edge_dump_omits_is_refused() -> None:
    raw = {**DS_RAW, "ntp": {"override": True, "enabled": False, "servers": []}}
    mod = ds(raw)
    _ = mod.data.for_edge()
    _ = mod.data.merge_patch({"ntp": {"enabled": True}})
    with pytest.raises(LossyFieldError) as exc:
        plan_module(mod, level=EDGE)
    assert exc.value.fields == ["ntp"]


def test_edge_edit_to_a_section_the_edge_raw_lacks_is_refused() -> None:
    mod = ds(DS_RAW)
    _ = mod.data.for_edge()
    _ = mod.data.merge_patch({"ntp": {"enabled": True}})
    with pytest.raises(LossyFieldError) as exc:
        plan_module(mod, level=EDGE)
    assert exc.value.fields == ["ntp"]


def test_edge_section_the_dump_omits_does_not_block_an_unrelated_edit() -> None:
    raw = {**DS_RAW, "ntp": {"override": True, "enabled": False, "servers": []}}
    mod = ds(raw)
    _ = mod.data.for_edge()
    mod.data.lan.management.cidr_prefix = 24
    plan = plan_module(mod, level=EDGE)
    assert plan.data["ntp"] == raw["ntp"]


def test_override_flag_the_document_lacks_is_named_as_one() -> None:
    raw = {
        **DS_RAW,
        "segments": [{"segment": desc(0, "Global Segment"), "bfd": {"enabled": False}}],
    }
    mod = ds(raw)
    _ = mod.data.for_edge()
    _ = mod.data.merge_patch(
        {"segments": {"Global Segment": {"bfd": {"enabled": True}}}}
    )
    with pytest.raises(LossyFieldError) as exc:
        plan_module(mod, level=EDGE)
    assert exc.value.fields == ['segments["Global Segment"].bfd.override']
    assert "override flag" in str(exc.value)


LOOPBACK_RAW: dict[str, Any] = {
    **DS_RAW,
    "loopbackInterfaces": {
        "LO1": {"cidrIp": "10.0.0.1", "cidrPrefix": 32, "ping_response": False}
    },
}


def test_the_default_of_an_absent_key_below_the_loopback_map_is_refused() -> None:
    mod = ds(LOOPBACK_RAW)
    _ = mod.data.for_edge()
    mod.data.loopback_interfaces["LO1"].advertise = True
    with pytest.raises(LossyFieldError) as exc:
        plan_module(mod, level=EDGE)
    assert exc.value.fields == ["loopback_interfaces.LO1.advertise"]


def test_a_patch_of_the_default_of_an_absent_key_below_the_loopback_map_is_no_change() -> (  # noqa: E501 (a test's name)
    None
):
    mod = ds(LOOPBACK_RAW)
    _ = mod.data.for_edge()
    _ = mod.data.merge_patch({"loopback_interfaces": {"LO1": {"advertise": True}}})
    assert plan_module(mod, level=EDGE).operation == "none"


def test_an_edit_below_the_loopback_map_is_written_to_the_key_as_read() -> None:
    mod = ds(LOOPBACK_RAW)
    _ = mod.data.for_edge()
    _ = mod.data.merge_patch({"loopback_interfaces": {"LO1": {"ping_response": True}}})
    plan = plan_module(mod, level=EDGE)
    assert [(str(c.path), c.before, c.after) for c in plan.changes] == [
        ("loopbackInterfaces.LO1.ping_response", False, True)
    ]
    assert plan.data["loopbackInterfaces"] == {
        "LO1": {"cidrIp": "10.0.0.1", "cidrPrefix": 32, "ping_response": True}
    }


def model_interface(name: str) -> dict[str, Any]:
    """A routed interface of a profile's model entry.

    It has keys and values the models do not keep.
    """
    return {
        "name": name,
        "disabled": False,
        "ospf": {"enabled": False, "area": ""},
        "l2": {"autonegotiation": True, "MTU": 1500, "futureKey": {"enabled": True}},
    }


def model_lan_interface(name: str) -> dict[str, Any]:
    return {"name": name, "disabled": False, "vendorKey": name.lower()}


MODELS_RAW: dict[str, Any] = {
    **DS_RAW,
    "models": {
        "edge510": {
            "routedInterfaces": [model_interface("GE3"), model_interface("GE4")],
            "lan": {
                "interfaces": [model_lan_interface("GE1"), model_lan_interface("GE2")]
            },
        },
        "edge6X0": {
            "routedInterfaces": [model_interface("GE3")],
            "lan": {"interfaces": []},
        },
    },
}


def test_one_edit_to_a_profile_interface_writes_that_interface_alone() -> None:
    mod = ds(MODELS_RAW)
    _ = mod.data.for_profile()
    _ = mod.data.merge_patch(
        {
            "models": {
                "edge510": {
                    "routed_interfaces": {"GE3": {"disabled": True}},
                    "lan": {"interfaces": {"GE2": {"disabled": True}}},
                }
            }
        }
    )
    plan = plan_module(mod, level=PROFILE)
    assert [(str(c.path), c.before, c.after) for c in plan.changes] == [
        ("models.edge510.routedInterfaces[GE3].disabled", False, True),
        ("models.edge510.lan.interfaces[GE2].disabled", False, True),
    ]
    expected = copy.deepcopy(MODELS_RAW)
    expected["models"]["edge510"]["routedInterfaces"][0]["disabled"] = True
    expected["models"]["edge510"]["lan"]["interfaces"][1]["disabled"] = True
    assert plan.data == expected


def test_an_edge_only_field_below_the_models_map_is_refused_on_a_profile() -> None:
    mod = ds(MODELS_RAW)
    _ = mod.data.for_profile()
    _ = mod.data.merge_patch(
        {"models": {"edge510": {"routed_interfaces": {at(0): {"description": "up"}}}}}
    )
    with pytest.raises(LossyFieldError) as exc:
        plan_module(mod, level=PROFILE)
    assert exc.value.fields == ["models.edge510.routed_interfaces[GE3].description"]


def test_a_list_inside_a_lag_interface_is_written_item_by_item() -> None:
    """A list in an interface other than a plain port is read as the interface's own."""
    raw = {
        **DS_RAW,
        "models": {
            "edge510": {
                "routedInterfaces": [
                    {
                        "name": "LAG1",
                        "disabled": False,
                        "slaveInterfaces": [
                            {"name": "GE5", "portPriority": 1},
                            {"name": "GE6", "portPriority": 2, "futureSlave": True},
                        ],
                    }
                ],
                "lan": {"interfaces": []},
            }
        },
    }
    mod = ds(raw)
    _ = mod.data.for_profile()
    _ = mod.data.merge_patch(
        {
            "models": {
                "edge510": {
                    "routed_interfaces": {
                        "LAG1": {"slave_interfaces": {"GE5": {"port_priority": 5}}}
                    }
                }
            }
        }
    )
    plan = plan_module(mod, level=PROFILE)
    assert [str(c.path) for c in plan.changes] == [
        "models.edge510.routedInterfaces[LAG1].slaveInterfaces[GE5].portPriority"
    ]
    slaves = plan.data["models"]["edge510"]["routedInterfaces"][0]["slaveInterfaces"]
    assert slaves == [
        {"name": "GE5", "portPriority": 5},
        {"name": "GE6", "portPriority": 2, "futureSlave": True},
    ]


# --- an item read without an ID is sent without one ------------------------

QOS_RULE: dict[str, Any] = {
    "name": "r1",
    "match": {},
    "action": {
        "edge2EdgeRouteAction": {},
        "edge2DataCenterRouteAction": {},
        "edge2CloudRouteAction": {},
        "QoS": {},
    },
}


def qos(*rules: dict[str, Any]) -> QosConfigurationModule[Edge]:
    raw = {"segments": [{"segment": desc(0, "Global Segment"), "rules": list(rules)}]}
    return QosConfigurationModule[Edge].model_validate(
        make_module_json("QOS", copy.deepcopy(raw))
    )


def bgp_ds() -> DeviceSettingsConfigurationModule:
    bgp = {
        "enabled": True,
        "ASN": "65000",
        "neighbors": [{"neighborIp": "10.0.0.1", "neighborAS": "65001"}],
        "filters": [{"name": "f1", "rules": []}],
    }
    segment = {"segment": desc(0, "Global Segment"), "bgp": bgp}
    return ds({**DS_RAW, "segments": [segment]})


def test_no_edit_sends_a_rule_read_without_an_id_as_read() -> None:
    plan = plan_module(qos(QOS_RULE), level=EDGE)
    assert (plan.operation, plan.changes) == ("none", ())
    assert plan.data["segments"][0]["rules"] == [QOS_RULE]


@pytest.mark.parametrize("level", [EDGE, PROFILE])
def test_no_edit_sends_bgp_items_read_without_ids_as_read(level: ConfigContext) -> None:
    mod = bgp_ds()
    plan = plan_module(mod, level=level)
    assert (plan.operation, plan.changes) == ("none", ())
    assert plan.data == mod.raw_data


def test_an_edit_in_a_rule_without_an_id_does_not_stamp_one() -> None:
    other = {
        **QOS_RULE,
        "name": "r2",
        "ruleLogicalId": "00000000-0000-0000-0000-0000000000aa",
    }
    mod = qos(QOS_RULE, other)
    mod.data.segments[0].rules[0].match.source_ip = "10.1.1.1"
    plan = plan_module(mod, level=EDGE)
    r1, r2 = plan.data["segments"][0]["rules"]
    assert "ruleLogicalId" not in r1
    assert r2 == other
    assert [str(c.path) for c in plan.changes] == [
        'segments["Global Segment"].rules[r1].match.sip'
    ]


def test_an_edit_elsewhere_does_not_stamp_bgp_ids() -> None:
    mod = bgp_ds()
    mod.data.lan.management.cidr_prefix = 24
    plan = plan_module(mod, level=EDGE)
    bgp = plan.data["segments"][0]["bgp"]
    assert "id" not in bgp["neighbors"][0]
    assert "id" not in bgp["filters"][0]
    assert [str(c.path) for c in plan.changes] == ["lan.management"]


def test_rules_read_without_ids_pair_by_name_and_cause_no_write() -> None:
    # A rule read without a ruleLogicalId has none, so the rules pair by name.
    second: dict[str, Any] = {**QOS_RULE, "name": "r2"}
    mod = qos(QOS_RULE, second)
    assert plan_module(mod, level=EDGE).operation == "none"
    mod.data.segments[0].rules[1].action.edge_to_edge_encryption = False
    plan = plan_module(mod, level=EDGE)
    r1, r2 = plan.data["segments"][0]["rules"]
    assert r1 == QOS_RULE
    assert r2 == {
        **second,
        "action": {**second["action"], "edgeToEdgeEncryption": False},
    }
    assert [str(c.path) for c in plan.changes] == [
        'segments["Global Segment"].rules[r2].action.edgeToEdgeEncryption'
    ]


def test_repeated_names_without_ids_are_paired_as_the_model_has_them() -> None:
    # No ID is made for a rule read without one, so twins of one name pair as
    # the model holds them, not by position: each keeps its own unknown keys.
    first = {**QOS_RULE, "name": "dup", "futureA": 1}
    second = {**QOS_RULE, "name": "dup", "futureB": 2}
    second["action"] = {**QOS_RULE["action"], "edgeToEdgeEncryption": False}

    swapped = qos(first, second)
    swapped.data.segments[0].rules.reverse()
    rules = plan_module(swapped, level=EDGE).data["segments"][0]["rules"]
    assert [r["action"].get("edgeToEdgeEncryption", True) for r in rules] == [
        False,
        True,
    ]
    assert [(r.get("futureA"), r.get("futureB")) for r in rules] == [
        (None, 2),
        (1, None),
    ]

    replaced = qos(first, second)
    model_rules = replaced.data.segments[0].rules
    del model_rules[0]
    model_rules.append(
        type(model_rules[0]).model_validate({**QOS_RULE, "name": "fresh"})
    )
    survivor, fresh = plan_module(replaced, level=EDGE).data["segments"][0]["rules"]
    assert fresh["name"] == "fresh"
    assert "futureA" not in fresh
    assert "futureB" not in fresh
    assert "futureA" not in survivor


def test_a_new_item_keeps_the_id_it_is_given() -> None:
    mod = qos(QOS_RULE)
    rule_type = type(mod.data.segments[0].rules[0])
    mod.data.segments[0].rules.append(
        rule_type.model_validate({**QOS_RULE, "name": "r2", "ruleLogicalId": "given"})
    )
    mod.data.segments[0].rules.append(
        rule_type.model_validate({**QOS_RULE, "name": "r3"})
    )
    plan = plan_module(mod, level=EDGE)
    r1, r2, r3 = plan.data["segments"][0]["rules"]
    assert "ruleLogicalId" not in r1
    assert r2["ruleLogicalId"] == "given"
    assert "ruleLogicalId" not in r3  # the VCO makes it


# --- a deviceSettings segment the edge lacks -------------------------------


def static_route(destination: str) -> dict[str, Any]:
    return {
        "destination": destination,
        "netmask": "255.255.255.0",
        "gateway": "192.0.2.1",
        "cidrPrefix": 24,
    }


DS_PROFILE_RAW: dict[str, Any] = {
    "lan": {"networks": [], "interfaces": []},
    "segments": [
        {"segment": desc(0, "Global Segment"), "routes": {"static": []}},
        {
            "segment": desc(2, "Guest"),
            "routes": {
                "static": [static_route("192.0.2.0")],
                "staticV6": [],
                "icmpProbes": [],
            },
            "bgp": {"enabled": True, "ASN": "65000"},
        },
    ],
}
DS_EDGE_RAW: dict[str, Any] = {
    "lan": {
        "networks": [{"vlanId": 1, "name": "n", "cost": 10, "override": False}],
        "interfaces": [],
    },
    "segments": [{"segment": desc(0, "Global Segment"), "routes": {"static": []}}],
}
DS_PLACEHOLDER: dict[str, Any] = {
    "segment": desc(2, "Guest"),
    "routes": {"static": []},
}


def test_an_unrelated_edit_adds_a_device_settings_segment_with_empty_static_routes() -> (  # noqa: E501 (a test's name)
    None
):
    mod, profile = ds(DS_EDGE_RAW), ds(DS_PROFILE_RAW, module_id=2)
    assert plan_module(mod, level=EDGE, profile=profile).operation == "none"
    mod.data.lan.networks[0].cost += 1
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.operation == "update"
    assert plan.data["segments"] == [DS_EDGE_RAW["segments"][0], DS_PLACEHOLDER]
    assert plan.reconciled_segments == ("Guest",)
    assert [str(c.path) for c in plan.changes] == ["lan.networks[1].cost"]


def test_the_device_settings_placeholder_copies_nothing_of_the_profile_segment() -> (
    None
):
    mod, profile = ds(DS_EDGE_RAW), ds(DS_PROFILE_RAW, module_id=2)
    mod.data.lan.networks[0].cost += 1
    written = plan_module(mod, level=EDGE, profile=profile).data["segments"][1]
    assert set(written) == {"segment", "routes"}
    assert written["routes"] == {"static": []}
    assert DS_PROFILE_RAW["segments"][1]["routes"]["static"]  # the profile is untouched


def test_a_device_settings_segment_the_edge_drops_comes_back_with_empty_static_routes() -> (  # noqa: E501 (a test's name)
    None
):
    raw = copy.deepcopy(DS_EDGE_RAW)
    raw["segments"].append(
        {
            "segment": desc(2, "Guest"),
            "routes": {"static": [static_route("198.51.100.0")]},
        }
    )
    mod, profile = ds(raw), ds(DS_PROFILE_RAW, module_id=2)
    del mod.data.segments[1]
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert plan.operation == "update"
    assert plan.data["segments"] == [raw["segments"][0], DS_PLACEHOLDER]
    assert plan.reconciled_segments == ("Guest",)


def test_a_device_settings_segment_in_a_profile_without_routes_still_gets_static() -> (
    None
):
    profile_raw = {
        **DS_PROFILE_RAW,
        "segments": [
            DS_PROFILE_RAW["segments"][0],
            {"segment": desc(2, "Guest")},
        ],
    }
    mod, profile = ds(DS_EDGE_RAW), ds(profile_raw, module_id=2)
    mod.data.lan.networks[0].cost += 1
    written = plan_module(mod, level=EDGE, profile=profile).data["segments"][1]
    assert written == DS_PLACEHOLDER


def test_a_device_settings_placeholder_for_a_later_segment_plans_nothing() -> None:
    profile_raw: dict[str, Any] = copy.deepcopy(DS_PROFILE_RAW)
    profile_raw["segments"].append(
        {"segment": desc(3, "Voice"), "routes": {"static": []}}
    )
    mod, profile = ds(DS_EDGE_RAW), ds(profile_raw, module_id=2)
    mod.data.bind_profile(profile.raw_data)
    _ = mod.data.segment("Voice")
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert (plan.operation, plan.data, plan.changes) == ("none", DS_EDGE_RAW, ())
    mod.data.lan.networks[0].cost += 1
    plan = plan_module(mod, level=EDGE, profile=profile)
    assert [str(c.path) for c in plan.changes] == ["lan.networks[1].cost"]
    assert plan.data["segments"] == [
        DS_EDGE_RAW["segments"][0],
        DS_PLACEHOLDER,
        {"segment": desc(3, "Voice"), "routes": {"static": []}},
    ]


# A firewall segment has no outbound override flag: the VCO and the edge have no
# such key, so a rule edit must write the rule and nothing else, at either level.
# The regression guard is that FirewallSegment declares no such field (see
# test_firewall_markers.py); the profile-level cases are behaviour checks, as no
# override flag was ever written at the profile level.


def _has_key(value: object, key: str) -> bool:
    if isinstance(value, dict):
        return key in value or any(_has_key(v, key) for v in value.values())  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    if isinstance(value, list):
        return any(_has_key(v, key) for v in value)  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    return False


def _fw_rule(name: str, verdict: str = "allow") -> dict[str, Any]:
    return {"name": name, "action": {"allow_or_deny": verdict}, "match": {}}


FW_OUTBOUND_RAW: dict[str, Any] = {
    "segments": [
        {
            "segment": desc(0, "Global Segment"),
            "outbound": [_fw_rule("keep"), _fw_rule("mine")],
        }
    ]
}
GLOBAL_OUTBOUND = 'segments["Global Segment"].outbound'


@pytest.mark.parametrize(
    "level", [EDGE, ConfigContext.PROFILE], ids=["edge", "profile"]
)
@pytest.mark.parametrize(
    ("rule_patch", "path"),
    [
        pytest.param(
            {"new": add({"action": {"allow_or_deny": "deny"}, "match": {}})},
            f"{GLOBAL_OUTBOUND}[new]",
            id="add",
        ),
        pytest.param(
            {"mine": {"action": {"allow_or_deny": "deny"}}},
            f"{GLOBAL_OUTBOUND}[mine].action.allow_or_deny",
            id="edit",
        ),
        pytest.param({"mine": delete()}, f"{GLOBAL_OUTBOUND}[mine]", id="delete"),
    ],
)
def test_an_outbound_rule_patch_writes_the_rule_and_no_override_flag(
    level: ConfigContext, rule_patch: dict[str, Any], path: str
) -> None:
    mod = fw(FW_OUTBOUND_RAW, layer=layer_for(level))
    _ = mod.data.for_context(level)
    _ = mod.data.merge_patch({"segments": {"Global Segment": {"outbound": rule_patch}}})
    plan = plan_module(mod, level=level)
    assert plan.operation == "update"
    assert [c.path for c in plan.changes] == [path]
    assert not _has_key(plan.data, "outboundOverride")
    assert not _has_key(plan.data, "outbound_override")
    assert (
        plan.data["segments"][0]["segment"] == FW_OUTBOUND_RAW["segments"][0]["segment"]
    )


def test_a_firewall_segment_dumps_no_override_key_even_when_new() -> None:
    raw = copy.deepcopy(FW_OUTBOUND_RAW)
    mod = fw(raw, layer=Edge)
    assert not _has_key(
        mod.data.model_dump(mode="json", by_alias=True), "outboundOverride"
    )
    _ = mod.data.merge_patch(
        {"segments": {"Global Segment": {"outbound": {"new": add(_fw_rule("new"))}}}}
    )
    assert not _has_key(plan_module(mod, level=EDGE).data, "outboundOverride")


# --- a key an older version wrote into the raw data -------------------------
# A write drops it from every segment entry and lists each removal as a change;
# a plan with nothing else to write stays "none" and reports it (legacy_keys),
# like the segments a module lacks.

STRAY_PATH = 'segments["Global Segment"].outboundOverride'
STRAY_RAW: dict[str, Any] = {
    "segments": [
        {
            "segment": desc(0, "Global Segment"),
            "outboundOverride": True,
            "outbound": [_fw_rule("keep"), _fw_rule("mine")],
        },
        {"segment": desc(2, "Guest"), "outbound": []},
    ]
}


@pytest.mark.parametrize(
    "level", [EDGE, ConfigContext.PROFILE], ids=["edge", "profile"]
)
def test_a_stray_override_key_with_no_edit_is_reported_and_not_written(
    level: ConfigContext,
) -> None:
    mod = fw(STRAY_RAW, layer=layer_for(level))
    plan = plan_module(mod, level=level)
    assert (plan.operation, plan.changes) == ("none", ())
    assert plan.data == STRAY_RAW  # the raw data as read
    assert [str(k) for k in plan.legacy_keys] == [STRAY_PATH]
    assert plan.render() == (
        "firewall: none\n"
        f"  legacy keys (dropped when the module is written): {STRAY_PATH}"
    )


@pytest.mark.parametrize(
    "level", [EDGE, ConfigContext.PROFILE], ids=["edge", "profile"]
)
def test_a_stray_override_key_is_dropped_and_listed_when_a_rule_is_edited(
    level: ConfigContext,
) -> None:
    mod = fw(STRAY_RAW, layer=layer_for(level))
    _ = mod.data.for_context(level)
    _ = mod.data.merge_patch(
        {
            "segments": {
                "Global Segment": {
                    "outbound": {"mine": {"action": {"allow_or_deny": "deny"}}}
                }
            }
        }
    )
    plan = plan_module(mod, level=level)
    assert plan.operation == "update"
    assert {str(c.path) for c in plan.changes} == {
        STRAY_PATH,
        f"{GLOBAL_OUTBOUND}[mine].action.allow_or_deny",
    }
    assert f"  - {STRAY_PATH}" in plan.render().splitlines()
    assert not _has_key(plan.data, "outboundOverride")
    assert [str(k) for k in plan.legacy_keys] == [STRAY_PATH]
    assert plan.data["segments"][1] == STRAY_RAW["segments"][1]


def test_a_stray_override_key_is_dropped_from_every_segment_entry() -> None:
    raw = copy.deepcopy(STRAY_RAW)
    raw["segments"][1]["outboundOverride"] = False
    mod = fw(raw, layer=Edge)
    mod.data.segments[1].firewall_logging_enabled = True
    plan = plan_module(mod, level=EDGE)
    assert not _has_key(plan.data, "outboundOverride")
    assert len(plan.legacy_keys) == 2


def test_a_stray_override_key_is_dropped_from_an_insert_too() -> None:
    mod = fw(STRAY_RAW, layer=Edge)
    mod._is_new = True  # pyright: ignore[reportPrivateUsage]
    mod.data.segments[0].outbound[0].name = "other"
    plan = plan_module(mod, level=EDGE)
    assert plan.operation == "insert"
    assert not _has_key(plan.data, "outboundOverride")
    assert f"- {STRAY_PATH}" in plan.render()


def test_only_a_firewall_module_has_legacy_keys() -> None:
    raw = copy.deepcopy(DS_EDGE_RAW)
    raw["segments"][0]["outboundOverride"] = True
    mod = ds(raw)
    mod.data.lan.networks[0].cost += 1
    plan = plan_module(mod, level=EDGE)
    assert plan.legacy_keys == ()
    assert plan.data["segments"][0]["outboundOverride"] is True


# --- override flags a write turns on -----------------------------------------

BGP = 'segments["Global Segment"].bgp'
OVERRIDE_NOTE = (
    "(the edge's own values apply there from now on, and the profile's no longer do)"
)
ADD_NEIGHBOR: dict[str, Any] = {
    "segments": {
        "Global Segment": {
            "bgp": {"neighbors": {"10.0.0.2": add({"neighbor_as": "65002"})}}
        }
    }
}


def bgp_module(**flag: bool) -> DeviceSettingsConfigurationModule:
    """Edge device settings whose one segment has an empty BGP section.

    *flag* is its ``override`` key, if any.
    """
    bgp = {**flag, "enabled": False, "ASN": "", "neighbors": [], "filters": []}
    segment = {"segment": desc(0, "Global Segment"), "bgp": bgp}
    mod = ds({**DS_RAW, "segments": [segment]})
    _ = mod.data.for_edge()
    return mod


def test_a_patch_inside_an_inherited_section_turns_its_override_on_and_the_plan_says_so() -> (  # noqa: E501 (a test's name)
    None
):
    mod = bgp_module(override=False)
    _ = mod.data.merge_patch(ADD_NEIGHBOR)
    plan = plan_module(mod, level=EDGE)
    assert [p.parts for p in plan.overrides_turned_on] == [
        ("segments", Key("Global Segment"), "bgp")
    ]
    lines = plan.render().splitlines()
    assert lines[0] == "device_settings: update"
    assert lines[1] == f"  ~ {BGP}.override: false -> true"
    assert lines[2].startswith(f'  + {BGP}.neighbors["10.0.0.2"] (first): ')
    assert lines[3:] == [
        "  refs: sent as read",
        f"  override turned on: {BGP} {OVERRIDE_NOTE}",
    ]
    # The edge layer's own section is sent; nothing of a profile's is in it.
    sent = plan.data["segments"][0]["bgp"]
    assert (sent["override"], sent["enabled"], sent["ASN"]) == (True, False, "")
    assert [n["neighborIp"] for n in sent["neighbors"]] == ["10.0.0.2"]


def test_a_flag_that_was_on_is_not_listed() -> None:
    mod = bgp_module(override=True)
    _ = mod.data.merge_patch(ADD_NEIGHBOR)
    plan = plan_module(mod, level=EDGE)
    assert plan.operation == "update"
    assert plan.overrides_turned_on == ()
    assert "override turned on" not in plan.render()


def test_a_flag_the_patch_sets_alone_is_listed_too() -> None:
    mod = bgp_module(override=False)
    _ = mod.data.merge_patch(
        {"segments": {"Global Segment": {"bgp": {"override": True}}}}
    )
    plan = plan_module(mod, level=EDGE)
    assert [str(c.path) for c in plan.changes] == [f"{BGP}.override"]
    assert [str(p) for p in plan.overrides_turned_on] == [BGP]


def test_the_flag_of_a_list_item_is_listed_at_the_item() -> None:
    mod = ds(DS_EDGE_RAW)
    _ = mod.data.for_edge()
    _ = mod.data.merge_patch({"lan": {"networks": {"1": {"cost": 11}}}})
    plan = plan_module(mod, level=EDGE)
    assert [str(c.path) for c in plan.changes] == [
        "lan.networks[1].cost",
        "lan.networks[1].override",
    ]
    assert [str(p) for p in plan.overrides_turned_on] == ["lan.networks[1]"]
    assert (
        plan.render().splitlines()[-1]
        == f"  override turned on: lan.networks[n] {OVERRIDE_NOTE}"
    )


def test_a_plan_that_turns_no_flag_on_lists_none() -> None:
    mod = ds(DS_EDGE_RAW)
    assert plan_module(mod, level=EDGE).overrides_turned_on == ()
    mod.data.lan.networks[0].cost += 1  # an assignment sets no flag
    plan = plan_module(mod, level=EDGE)
    assert (plan.operation, plan.overrides_turned_on) == ("update", ())


def test_a_profile_has_no_override_flag_to_turn_on() -> None:
    mod = ds({**DS_RAW, "ntp": {"enabled": False, "servers": []}})
    _ = mod.data.for_profile()
    _ = mod.data.merge_patch({"ntp": {"enabled": True}})
    plan = plan_module(mod, level=PROFILE)
    assert [str(c.path) for c in plan.changes] == ["ntp.enabled"]
    assert plan.overrides_turned_on == ()


def test_a_section_read_without_its_flag_still_refuses_the_patch() -> None:
    mod = bgp_module()
    _ = mod.data.merge_patch(ADD_NEIGHBOR)
    with pytest.raises(LossyFieldError) as exc:
        plan_module(mod, level=EDGE)
    assert exc.value.fields == [f"{BGP}.override"]
    assert [str(p) for p in exc.value.override_flags] == [f"{BGP}.override"]


def test_data_given_as_a_dict_is_planned_as_plain_json() -> None:
    qos = QosConfigurationModule[Edge].model_validate(
        make_module_json("QOS", {"segments": []})
    )
    data = {"segments": [], "stamp": uuid.UUID(int=7)}

    plan = plan_module(qos, data)

    assert plan.data == {
        "segments": [],
        "stamp": "00000000-0000-0000-0000-000000000007",
    }
    assert json.loads(json.dumps(plan.data)) == plan.data
    # What the caller gave is not changed.
    assert isinstance(data["stamp"], uuid.UUID)


def test_a_value_given_in_its_text_form_or_as_an_object_plans_the_same() -> None:
    raw = {"segments": [], "stamp": "00000000-0000-0000-0000-000000000007"}
    qos = QosConfigurationModule[Edge].model_validate(make_module_json("QOS", raw))
    plan = plan_module(qos, {"segments": [], "stamp": uuid.UUID(int=7)})
    assert plan.operation == "none"


# --- the refs a plan derives from the data ------------------------------------

CSS_PROVIDER = "deviceSettings:css:provider"
PRIMARY_PATH = 'segments["Global Segment"].dns.primary_provider.service'
DNS_A_IDENTITY = NetworkServiceIdentity("dns-a", uuid.UUID(DNS_A), 701, "dns")
DNS_B_IDENTITY = NetworkServiceIdentity("dns-b", uuid.UUID(DNS_B), 702, "dns")
SEG0_IDENTITY = SegmentIdentity("Global Segment", 0, SEG0_OBJECT, uuid.UUID(SEG0))
NOT_READ = "(it came from configuration/getConfigurationModules)"


def an_edit_of_the_data(data: DeviceSettingsData) -> None:
    """An edit of the data that no ref owner sees."""
    _ = data.merge_patch({"ntp": {"enabled": True}})


def raw_refs_of(module: ConfigurationModuleBase) -> dict[str, Any]:
    return cast("dict[str, Any]", module.raw_refs)


async def test_a_provider_set_plans_an_update_of_the_data_as_read_with_its_row() -> (
    None
):
    module = unset_provider_module()
    current = copy_of_data(module)
    current = with_primary_provider(current, uuid.UUID(DNS_A))
    plan = plan_module(module, current, resolvers=await table_registry(DNS_A_IDENTITY))
    assert plan.operation == "update"
    assert plan.data == module.raw_data
    assert plan.changes == ()
    (change,) = plan.ref_changes
    assert (change.added, change.name, change.segment) == (
        True,
        PRIMARY,
        "Global Segment",
    )
    assert plan.refs == {
        SEGMENT: segment_row(0, SEG0_OBJECT, SEG0),
        PRIMARY: [change.row],
    }
    assert plan.warnings == ()


def test_a_provider_cleared_plans_an_update_that_removes_its_row() -> None:
    module = primary_provider_module()
    current = copy_of_data(module)
    current = with_primary_provider(current, None)
    plan = plan_module(module, current)
    assert (plan.operation, plan.data) == ("update", module.raw_data)
    (change,) = plan.ref_changes
    assert not change.added
    assert change.row == primary_provider_row()
    assert plan.refs == {SEGMENT: segment_row(0, SEG0_OBJECT, SEG0)}
    lines = plan.render().splitlines()
    assert f"  - refs {PRIMARY_PATH}: {DNS_A}" in lines


def test_a_data_edit_of_device_settings_with_segments_sends_its_refs_as_read() -> None:
    module = primary_provider_module(
        {
            "deviceSettings:vnfs:edge": [
                {
                    **service_row(
                        "deviceSettings:vnfs:edge", DNS_B, 810, SEG0_OBJECT, SEG0
                    ),
                    "type": "securityVnf",
                }
            ],
            "objectGroup:portGroup": [{"ref": "objectGroup:portGroup"}],
        }
    )
    current = copy_of_data(module)
    an_edit_of_the_data(current)
    plan = plan_module(module, current)
    assert (plan.operation, plan.ref_changes) == ("update", ())
    assert plan.refs == {
        name: rows
        for name, rows in raw_refs_of(module).items()
        if name not in ("deviceSettings:vnfs:edge", "objectGroup:portGroup")
    }
    assert "  refs: sent as read" in plan.render().splitlines()
    assert "refs: replaced" not in plan.render()


def test_a_data_edit_of_qos_with_segments_sends_its_refs_as_read() -> None:
    refs: dict[str, Any] = {"x": [1], "y": 2}
    qos = QosConfigurationModule[Edge].model_validate(
        make_module_json(
            "QOS", {"segments": [{"segment": desc(0, "Global Segment")}]}, refs=refs
        )
    )
    qos.data.service_rate_limit.set_local(ServiceRateLimit(input_type="percent"))
    plan = plan_module(qos, level=EDGE)
    assert (plan.operation, plan.refs, plan.ref_changes) == ("update", refs, ())
    assert "  refs: sent as read" in plan.render().splitlines()


def test_a_plan_of_plain_data_with_segments_sends_the_refs_as_read() -> None:
    module = primary_provider_module()
    edited: dict[str, Any] = copy.deepcopy(cast("dict[str, Any]", module.raw_data))
    edited["syslog_forwarding"] = True
    plan = plan_module(module, edited)
    assert (plan.operation, plan.ref_changes) == ("update", ())
    assert plan.refs == module.raw_refs
    same = copy.deepcopy(cast("dict[str, Any]", module.raw_data))
    unchanged = plan_module(module, same)
    assert (unchanged.operation, unchanged.refs) == ("none", None)


def test_a_plan_with_nothing_to_write_has_no_refs() -> None:
    module = primary_provider_module()
    plan = plan_module(module)
    assert (plan.operation, plan.refs, plan.ref_changes) == ("none", None, ())
    assert plan.data == module.raw_data
    assert plan.render() == "device_settings: none"
    unread = plan_module(primary_provider_module(refs_loaded=False))
    assert (unread.operation, unread.refs) == ("none", None)


def test_a_data_edit_of_a_module_without_segments_sends_no_refs() -> None:
    module = ds_module([], {SEGMENT: segment_row(0, SEG0_OBJECT, SEG0)})
    current = copy_of_data(module)
    an_edit_of_the_data(current)
    plan = plan_module(module, current)
    assert (plan.operation, plan.refs) == ("update", None)


def test_a_module_that_never_carried_data_sends_no_refs() -> None:
    mod = FirewallConfigurationModule[Edge].model_construct(
        name="firewall", data=FirewallData[Edge](segments=[], firewall_enabled=False)
    )
    plan = plan_module(mod, level=EDGE)
    assert (plan.operation, plan.refs, plan.ref_changes) == ("update", None, ())


async def test_a_module_whose_refs_were_not_read_refuses_an_owner_edit() -> None:
    module = unset_provider_module(refs_loaded=False)
    current = copy_of_data(module)
    current = with_primary_provider(current, uuid.UUID(DNS_A))
    with pytest.raises(RefsNotLoadedError) as caught:
        plan_module(module, current, resolvers=await table_registry(DNS_A_IDENTITY))
    assert caught.value.module_name == "device_settings"
    assert caught.value.paths == (PRIMARY_PATH,)
    message = str(caught.value)
    assert PRIMARY_PATH in message
    assert NOT_READ in message
    assert "configuration/getConfiguration" in message
    assert "modules" in message
    assert "edge/getEdgeConfigurationStack" in message
    assert '{"edgeId": <edge ID>}' in message
    assert '"enterpriseId": <enterprise ID>' in message


def test_a_module_whose_refs_were_not_read_refuses_a_write_with_segments() -> None:
    module = primary_provider_module(refs_loaded=False)
    current = copy_of_data(module)
    an_edit_of_the_data(current)
    with pytest.raises(RefsNotLoadedError) as caught:
        plan_module(module, current)
    assert (caught.value.module_name, caught.value.paths) == ("device_settings", ())
    assert NOT_READ in str(caught.value)
    assert "replace" in str(caught.value)


def test_a_module_whose_refs_were_not_read_plans_any_other_write_without_refs() -> None:
    module = ds_module([], MISSING, refs_loaded=False)
    current = copy_of_data(module)
    an_edit_of_the_data(current)
    plan = plan_module(module, current)
    assert (plan.operation, plan.refs, plan.ref_changes) == ("update", None, ())

    firewall = FirewallConfigurationModule[Edge].model_validate(
        make_module_json("firewall", copy.deepcopy(EDGE_RAW)),
        context={"refs_loaded": False},
    )
    firewall.data.firewall_enabled.set_local(False)
    plan = plan_module(firewall, level=EDGE)
    assert (plan.operation, plan.refs) == ("update", None)


def test_render_lists_ref_rows_and_warnings() -> None:
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True), css={})],
        {
            SEGMENT: segment_row(0, SEG0_OBJECT, SEG0),
            PRIMARY: primary_provider_row(),
            CSS_PROVIDER: service_row(CSS_PROVIDER, DNS_B, 702, SEG0_OBJECT, SEG0),
        },
    )
    current = copy_of_data(module)
    current = with_primary_provider(current, None)
    plan = plan_module(module, current)
    lines = plan.render().splitlines()
    assert lines[:2] == [
        "device_settings: update",
        f"  - refs {PRIMARY_PATH}: {DNS_A}",
    ]
    (warning,) = plan.warnings
    assert warning.code == "ref_without_owner"
    assert lines[2:] == [f"  warning: {warning.message}"]
    # A module nobody edited still reports what disagrees in it.
    assert plan_module(module).render().splitlines()[0] == "device_settings: none"
    assert f"  warning: {warning.message}" in plan_module(module).render()


async def test_render_lists_an_added_row_with_its_value() -> None:
    module = unset_provider_module()
    current = copy_of_data(module)
    current = with_primary_provider(current, uuid.UUID(DNS_A))
    plan = plan_module(module, current, resolvers=await table_registry(DNS_A_IDENTITY))
    assert plan.render().splitlines() == [
        "device_settings: update",
        f"  + refs {PRIMARY_PATH}: {DNS_A}",
    ]


async def test_a_providers_ref_line_names_its_field() -> None:
    module = unset_provider_module()
    current = copy_of_data(module)
    current = with_primary_provider(current, uuid.UUID(DNS_A))
    plan = plan_module(module, current, resolvers=await table_registry(DNS_A_IDENTITY))
    (change,) = plan.ref_changes
    assert change.owner is not None
    (line,) = plan.ref_lines()
    assert line.startswith("  + refs segments[")
    assert line == f"  + refs {PRIMARY_PATH}: {DNS_A}"
    shown = Path.parse(line.removeprefix("  + refs ").removesuffix(f": {DNS_A}"))
    assert shown == plan.named(change.owner)
    assert reached(current, shown) == uuid.UUID(DNS_A)


async def test_a_changed_provider_has_both_its_ref_lines_at_its_field() -> None:
    module = primary_provider_module()
    current = copy_of_data(module)
    current = with_primary_provider(current, uuid.UUID(DNS_B))
    plan = plan_module(module, current, resolvers=await table_registry(DNS_B_IDENTITY))
    assert plan.ref_lines() == [
        f"  - refs {PRIMARY_PATH}: {DNS_A}",
        f"  + refs {PRIMARY_PATH}: {DNS_B}",
    ]


def test_an_owner_edit_without_resolvers_is_not_loaded() -> None:
    module = unset_provider_module()
    current = copy_of_data(module)
    current = with_primary_provider(current, uuid.UUID(DNS_A))
    with pytest.raises(ResolverNotLoadedError):
        plan_module(module, current)


def test_plan_module_has_no_refs_parameter() -> None:
    parameters = inspect.signature(plan_module).parameters
    assert "refs" not in parameters
    assert "resolvers" in parameters


# -- with_hub_rows --------------------------------------------------------------

HUB_ROW_REF = "deviceSettings:vpn:edgeHub"


def hub_ref_row(object_id: int, segment_object_id: int = SEG0_OBJECT) -> dict[str, Any]:
    return {
        "configurationId": 1,
        "moduleId": 2,
        "enterpriseObjectId": object_id,
        "ref": HUB_ROW_REF,
        "segmentObjectId": segment_object_id,
    }


async def plan_with_refs(refs: dict[str, Any] | None) -> ModulePlan:
    module = unset_provider_module()
    current = copy_of_data(module)
    _ = current.merge_patch({"ntp": {"enabled": True}})
    return dataclasses.replace(plan_module(module, current), refs=refs)


async def test_with_hub_rows_puts_an_added_row_in_the_refs_and_lists_it_as_a_change() -> (  # noqa: E501 (a test's name)
    None
):
    existing = hub_ref_row(601)
    plan = await plan_with_refs({HUB_ROW_REF: existing})
    new = hub_ref_row(602)
    result = with_hub_rows(
        plan, added=[new], removed=[], segments={SEG0_OBJECT: "Global Segment"}
    )
    assert result.refs == {HUB_ROW_REF: [existing, new]}
    assert plan.refs == {HUB_ROW_REF: existing}
    (change,) = result.ref_changes
    assert (change.added, change.name, change.segment) == (
        True,
        HUB_ROW_REF,
        "Global Segment",
    )
    assert (change.match, change.value, change.segment_object_id) == (
        "enterpriseObjectId",
        602,
        SEG0_OBJECT,
    )
    assert change.row == new
    assert f"  + refs {HUB_ROW_REF} (Global Segment): 602" in result.render()


async def test_with_hub_rows_takes_a_removed_row_out_and_drops_a_name_left_empty() -> (
    None
):
    gone = hub_ref_row(601)
    kept = hub_ref_row(602)
    plan = await plan_with_refs({HUB_ROW_REF: [gone, kept]})
    one = with_hub_rows(plan, added=[], removed=[gone])
    assert one.refs == {HUB_ROW_REF: [kept]}
    assert [(c.added, c.value) for c in one.ref_changes] == [(False, 601)]
    both = with_hub_rows(plan, added=[], removed=[gone, kept])
    assert both.refs == {}
    assert "  - refs " + HUB_ROW_REF + ": 601" in both.render()


async def test_with_hub_rows_matches_a_removed_row_by_object_and_segment() -> None:
    same_object_other_segment = hub_ref_row(601, SEG0_OBJECT + 1)
    gone = hub_ref_row(601)
    plan = await plan_with_refs({HUB_ROW_REF: [same_object_other_segment, gone]})
    result = with_hub_rows(plan, added=[], removed=[gone])
    assert result.refs == {HUB_ROW_REF: [same_object_other_segment]}


async def test_with_hub_rows_refuses_a_row_to_remove_that_the_refs_lack_and_a_plan_with_no_refs() -> (  # noqa: E501 (a test's name)
    None
):
    plan = await plan_with_refs({HUB_ROW_REF: hub_ref_row(601)})
    with pytest.raises(ValueError, match="there is none to remove") as lacking:
        _ = with_hub_rows(plan, added=[], removed=[hub_ref_row(699)])
    bare = await plan_with_refs(None)
    with pytest.raises(
        ValueError, match="hub rows go with an update that sends refs"
    ) as no_refs:
        _ = with_hub_rows(bare, added=[hub_ref_row(601)], removed=[])
    # The module by its python name; the row by its ref name, which is data.
    assert str(lacking.value).startswith(
        f"device_settings: the refs hold no {HUB_ROW_REF} row for object 699"
    )
    assert str(no_refs.value).startswith("device_settings: hub rows go with")


def _stored_rule(name: str, **extra: object) -> dict[str, Any]:
    return {"name": name, "match": {}, "action": {"allow_or_deny": "allow"}, **extra}


def _outbound(ops: dict[str, object]) -> dict[str, object]:
    return {"segments": {"Global Segment": {"outbound": ops}}}


RULE_A = _stored_rule("a", ruleLogicalId="la", futureKey=1)
RULE_B = _stored_rule("b", ruleLogicalId="lb", futureKey=2)
TWO_RULES: dict[str, Any] = {
    "segments": [{"segment": desc(0, "Global Segment"), "outbound": [RULE_A, RULE_B]}]
}
DENY = {"action": {"allow_or_deny": "deny"}, "match": {}}
AT_A = 'segments["Global Segment"].outbound[a]'


@pytest.mark.parametrize("then", ["nothing", "change", "copy"])
def test_a_rule_deleted_and_added_again_under_its_name_is_a_new_rule(then: str) -> None:
    mod = fw(TWO_RULES, layer=Edge)
    _ = mod.data.merge_patch(_outbound({"a": delete()}))
    _ = mod.data.merge_patch(_outbound({"a": add(DENY, first=True)}))
    if then == "change":
        _ = mod.data.merge_patch(_outbound({"a": {"logging_enabled": True}}))
    data = copy.deepcopy(mod.data) if then == "copy" else mod.data
    assert data.segments[0].outbound[0].is_added
    assert not data.segments[0].outbound[1].is_added

    plan = plan_module(mod, data, level=EDGE)

    assert [
        (str(c.path), c.before is MISSING, c.after is MISSING) for c in plan.changes
    ] == [(AT_A, False, True), (AT_A, True, False)]
    assert plan.changes[0].before == RULE_A
    sent_a, sent_b = plan.data["segments"][0]["outbound"]
    assert sent_b == RULE_B
    assert (sent_a["name"], sent_a["action"]["allow_or_deny"]) == ("a", "deny")
    assert "futureKey" not in sent_a
    assert "ruleLogicalId" not in sent_a
    assert json.loads(json.dumps(plan.data)) == plan.data


def test_a_rule_changed_in_place_is_still_the_rule_as_read() -> None:
    mod = fw(TWO_RULES, layer=Edge)
    _ = mod.data.merge_patch(_outbound({"a": DENY}))
    plan = plan_module(mod, level=EDGE)
    assert [str(c.path) for c in plan.changes] == [f"{AT_A}.action.allow_or_deny"]
    assert plan.data["segments"][0]["outbound"][0] == {
        **RULE_A,
        "action": {"allow_or_deny": "deny"},
    }


def test_wire_dump_marks_only_the_items_an_add_built() -> None:
    mod = fw(TWO_RULES, layer=Edge)
    _ = mod.data.merge_patch(_outbound({"c": add(DENY)}))
    dumped = wire_dump(mod.data, EDGE)["segments"][0]["outbound"]
    assert [type(item) is AddedItem for item in dumped] == [False, False, True]
    assert json.dumps(dumped[2]) == json.dumps(dict(dumped[2]))  # JSON as its dict
    assert type(wire_dump(mod.data, EDGE)["segments"][0]) is dict


ALLOW_LA = {"match": {}, "action": {"allow_or_deny": "allow"}, "ruleLogicalId": "la"}


def _delete_and_add_again(
    mod: FirewallConfigurationModule[Edge], body: Mapping[str, object]
) -> None:
    _ = mod.data.merge_patch(_outbound({"a": delete()}))
    _ = mod.data.merge_patch(_outbound({"a": add(body, first=True)}))


def test_a_rule_added_again_as_it_was_is_still_a_new_rule() -> None:
    mod = fw(TWO_RULES, layer=Edge)
    _delete_and_add_again(mod, ALLOW_LA)
    new_dump = dict(wire_dump(mod.data, EDGE)["segments"][0]["outbound"][0])

    plan = plan_module(mod, level=EDGE)

    assert [
        (str(c.path), c.before is MISSING, c.after is MISSING) for c in plan.changes
    ] == [(AT_A, False, True), (AT_A, True, False)]
    assert plan.data["segments"][0]["outbound"] == [new_dump, RULE_B]
    assert "futureKey" not in plan.data["segments"][0]["outbound"][0]


def test_a_rule_added_again_as_stored_sends_what_is_stored() -> None:
    exact = dict(
        wire_dump(fw(TWO_RULES, layer=Edge).data, EDGE)["segments"][0]["outbound"][0]
    )
    assert "futureKey" not in exact
    stored = {"segments": [{**TWO_RULES["segments"][0], "outbound": [exact, RULE_B]}]}
    mod = fw(stored, layer=Edge)
    _delete_and_add_again(mod, {k: v for k, v in exact.items() if k != "name"})

    plan = plan_module(mod, level=EDGE)

    assert plan.data["segments"][0]["outbound"] == [exact, RULE_B]
    assert (plan.operation, plan.changes) == ("none", ())


def test_a_list_beside_an_added_rule_is_sent_as_read() -> None:
    rule_c = _stored_rule("c", ruleLogicalId="lc", futureKey=3)
    guest = {"segment": desc(1, "Guest"), "outbound": [rule_c], "futureKey": 4}
    mod = fw({"segments": [*TWO_RULES["segments"], guest]}, layer=Edge)
    _delete_and_add_again(mod, ALLOW_LA)

    plan = plan_module(mod, level=EDGE)

    assert [str(c.path) for c in plan.changes] == [AT_A, AT_A]
    assert plan.data["segments"][1] == guest
    assert plan.data["segments"][0]["outbound"][1] == RULE_B


def test_a_rule_deleted_and_added_again_is_not_rebased_onto_a_changed_module() -> None:
    mod = fw(TWO_RULES, layer=Edge)
    _delete_and_add_again(mod, DENY)
    plan = plan_module(mod, level=EDGE)
    changed_b = {**RULE_B, "action": {"allow_or_deny": "deny"}}
    fresh_raw = {
        "segments": [{**TWO_RULES["segments"][0], "outbound": [RULE_A, changed_b]}]
    }
    fresh = FirewallConfigurationModule[Edge].model_validate(
        make_module_json("firewall", copy.deepcopy(fresh_raw), version="v2")
    )

    with pytest.raises(ConfigConflictError) as caught:
        _ = rebase_onto(mod, plan, fresh)

    error = caught.value
    assert (error.sent, error.stated) == (False, False)
    assert error.module is fresh
    assert [(str(c.path), c.as_read is MISSING) for c in error.lost_edits] == [
        (AT_A, True)
    ]
    assert error.redo_patch() == {}
    assert [(str(c.path), c.as_read is MISSING) for c in error.not_redone()] == [
        (AT_A, True)
    ]
    # The way on: the delete and the add again, on the module as stored.
    _delete_and_add_again(fresh, DENY)
    again = plan_module(fresh, level=EDGE)
    assert [
        (str(c.path), c.before is MISSING, c.after is MISSING) for c in again.changes
    ] == [(AT_A, False, True), (AT_A, True, False)]
    assert again.data["segments"][0]["outbound"][1] == changed_b


def test_a_plan_that_holds_an_added_rule_dumps_to_yaml_as_its_plain_data() -> None:
    mod = fw(TWO_RULES, layer=Edge)
    _ = mod.data.merge_patch(_outbound({"c": add(DENY)}))
    plan = plan_module(mod, level=EDGE)
    assert type(plan.data["segments"][0]["outbound"][2]) is AddedItem
    plain = json.loads(json.dumps(plan.data))
    assert yaml.safe_dump(plan.data) == yaml.safe_dump(plain)
    assert yaml.dump(plan.data) == yaml.dump(plain)


def _library_models() -> set[type[VcoModel]]:
    found: set[type[VcoModel]] = set()
    prefix = configuration_models.__name__ + "."
    for info in pkgutil.walk_packages(configuration_models.__path__, prefix):
        for value in vars(importlib.import_module(info.name)).values():
            if isinstance(value, type) and issubclass(value, VcoModel):
                found.add(value)
    return found


def _serializes_as_any(annotation: object) -> bool:
    """Whether *annotation* holds a ``SerializeAsAny()`` at any depth."""
    # Typed as an alias of Annotated, SerializeAsAny is no class to isinstance.
    metadata: tuple[object, ...] = getattr(annotation, "__metadata__", ())
    return any(type(m).__name__ == "SerializeAsAny" for m in metadata) or any(
        _serializes_as_any(arg) for arg in get_args(annotation)
    )


def test_a_keyed_list_of_several_kinds_of_item_dumps_each_item_as_its_own_kind() -> (
    None
):
    unions = {
        f"{model.__name__}.{name}": field_info.annotation
        for model in _library_models()
        for name, field_info in model.model_fields.items()
        if get_key_spec(field_info) is not None
        and (items := list_item_type(field_info)) is not None
        and len(items.variants) > 1
    }
    assert "DeviceSettingsData.routed_interfaces" in unions
    assert "LanSettings.interfaces" in unions
    assert [name for name, ann in unions.items() if not _serializes_as_any(ann)] == []

    # A marked item of a kind that is not the first dumps as an item not marked.
    mod = ds(
        {
            **DS_RAW,
            "models": {
                "edge510": {
                    "routedInterfaces": [
                        {"name": "LAG1", "slaveInterfaces": [{"name": "GE5"}]}
                    ],
                    "lan": {"interfaces": []},
                }
            },
        }
    )
    models = mod.data.models
    assert isinstance(models, dict)
    interfaces = models["edge510"].routed_interfaces
    assert isinstance(interfaces, list)
    (lag,) = interfaces
    assert type(lag).__name__ == "RoutedInterfaceLag"
    unmarked = mod.data.model_dump(mode="json", by_alias=True)
    lag.mark_added()
    assert mod.data.model_dump(mode="json", by_alias=True) == unmarked


def test_a_lossy_edit_names_its_module_and_the_item_as_the_edited_data_has_it() -> None:
    # Two networks share a VLAN ID, so the edit is found at a position as read.
    def network(name: str, vlan: int) -> dict[str, object]:
        return {"name": name, "vlanId": vlan, "segmentId": 0}

    raw = {
        "lan": {
            "networks": [network("A", 1), network("B", 5), network("C", 5)],
            "interfaces": [],
        },
        "segments": [{"segment": desc(0, "Global Segment")}],
    }
    module = DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", raw), context={"config_level": EDGE}
    )
    networks = module.data.lan.networks
    del networks[0]  # the third network as read is the second now
    networks[1].cost = 10  # absent as read, and its default

    with pytest.raises(LossyFieldError) as exc:
        plan_module(module, level=EDGE)

    assert exc.value.module == "device_settings"
    assert exc.value.fields == ["lan.networks[C].cost"]
    assert str(exc.value).startswith(
        "device_settings: a save cannot write these edits: lan.networks[C].cost. "
    )
