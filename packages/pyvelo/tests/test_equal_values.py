"""A patch value equal to what the field holds is no change.

A document pyvelo gave (``model_dump`` or ``named_dump``) holds a value for
every field, the model's default where the key was absent when read. Given
back as a patch it plans nothing, and with one value edited it plans that
edit alone. A value that differs is merged as before: one a save cannot
write still raises ``LossyFieldError``. On the edge layer, a value equal to
the profile's leaves an inherited value inherited.
"""

import copy
from typing import Any

import pytest
from pydantic import MISSING
from pyvelo.client.exceptions import LossyFieldError
from pyvelo.client.module_write import plan_module
from pyvelo.client.schemas.configuration import (
    DeviceSettingsConfigurationModule,
    FirewallConfigurationModule,
    QosConfigurationModule,
)
from pyvelo.core import HIDDEN, ConfigContext, PatchError
from pyvelo.core.field_kind import Edge, Profile
from pyvelo.core.layers import bind_layers
from pyvelo.core.rebase import find_lossy_assignments
from pyvelo.testing import make_module_json

from .test_list_value_reconcile import (
    FILTER_RULE,
    I1,
    bgp_module,
    guest_rules,
    qos_module,
    rules_patch,
)
from .test_module_write import DS_RAW, EDGE_RAW, desc, ds, fw
from .test_qos_scenarios import COS_PROFILE, RULE, segment_of
from .test_rebase import Root
from .write_helpers import qos_mod

EDGE = ConfigContext.EDGE
NEIGHBOR_IP = "192.0.2.1"
PASSWORD = "s3cret-old"


def ds_module() -> DeviceSettingsConfigurationModule:
    """A device settings profile module: one BGP filter and a neighbor with a secret.

    Most of its keys are absent, so the model reads their defaults.
    """
    return bgp_module(
        filters=[{"name": "f1", "id": I1, "rules": [FILTER_RULE]}],
        neighbors=[
            {
                "neighborIp": NEIGHBOR_IP,
                "neighborAS": "65001",
                "enableMd5": True,
                "id": "00000000-0000-0000-0000-0000000000aa",
                "md5Password": PASSWORD,
            }
        ],
    )


def modules() -> list[Any]:
    return [qos_module(), ds_module()]


# --- a document given back --------------------------------------------------


@pytest.mark.parametrize("module", modules(), ids=["qos", "device_settings"])
def test_a_full_dump_given_back_plans_nothing(module: Any) -> None:
    raw = copy.deepcopy(module.raw_data)
    _ = module.data.merge_patch(module.data.model_dump(mode="json"))
    plan = plan_module(module)
    assert plan.operation == "none"
    assert plan.data == raw


@pytest.mark.parametrize("module", modules(), ids=["qos", "device_settings"])
def test_a_named_dump_given_back_plans_nothing(module: Any) -> None:
    named = module.data.named_dump()
    _ = module.data.merge_patch(named)
    plan = plan_module(module)
    assert plan.operation == "none"


def test_a_named_dump_keeps_the_masked_secret() -> None:
    module = ds_module()
    named: dict[str, Any] = module.data.named_dump()
    (neighbor,) = named["segments"][0]["bgp"]["neighbors"]
    assert neighbor["md5_password"] == HIDDEN
    _ = module.data.merge_patch(named)
    bgp = module.data.segments[0].bgp
    assert bgp is not MISSING
    assert bgp.neighbors[0].md5_password == PASSWORD
    assert plan_module(module).operation == "none"


def test_a_full_dump_with_one_rule_edited_plans_one_edit() -> None:
    module = qos_module()
    expected: Any = copy.deepcopy(module.raw_data)
    expected["segments"][1]["rules"][1]["action"]["QoS"]["txScheduler"]["priority"] = (
        "low"
    )
    document = module.data.model_dump(mode="json")
    rule = document["segments"][1]["rules"][1]
    assert rule["name"] == "B"
    rule["action"]["QoS"]["txScheduler"]["priority"] = "low"

    _ = module.data.merge_patch(document)

    plan = plan_module(module)
    assert plan.operation == "update"
    assert plan.data == expected
    assert [str(c.path) for c in plan.changes] == [
        "segments[Guest].rules[B].action.QoS.txScheduler.priority"
    ]


def test_a_list_value_of_full_dumps_plans_nothing() -> None:
    # Each item is paired with the rule it names and merged into it, so an
    # item equal to its rule leaves the rule as read, every default included.
    module = qos_module()
    value = [r.model_dump(mode="json") for r in guest_rules(module)]
    _ = module.data.merge_patch(rules_patch(value))
    assert plan_module(module).operation == "none"


# --- an edge module given back -----------------------------------------------

GUEST_SEGMENT: dict[str, Any] = {
    "segment": desc(1, "Guest"),
    "rules": [],
}


def qos_edge() -> tuple[QosConfigurationModule[Edge], QosConfigurationModule[Profile]]:
    """An edge QoS module that stores a ``null`` and both forms of a flagged object.

    ``serviceRateLimit`` is a stored ``null``. The global segment's
    ``cosMapping`` is local (its flag on); the guest segment's is stored with
    its flag off, which the backend runs with.
    """
    edge_raw = {
        "serviceRateLimit": None,
        "segments": [
            segment_of(cosMapping={**COS_PROFILE, "override": True}, rules=[RULE]),
            {**GUEST_SEGMENT, "cosMapping": {**COS_PROFILE, "override": False}},
        ],
    }
    edge = qos_mod(edge_raw, layer=Edge)
    profile = qos_mod(
        {"segments": [segment_of(cosMapping=COS_PROFILE)]}, layer=Profile, module_id=2
    )
    edge.data.bind_profile(profile.raw_data)
    return edge, profile


def firewall_edge() -> tuple[
    FirewallConfigurationModule[Edge], FirewallConfigurationModule[Profile]
]:
    """An edge firewall that stores ``null`` for a value and for a group member."""
    edge, profile = firewall_pair()
    raw = {
        "segments": [{"segment": desc(0, "Global Segment")}],
        "firewall_logging_enabled": None,
        "statefulFirewallSettingsV6": None,
        "syslog_forwarding": True,
    }
    edge = fw(raw, layer=Edge)
    bind_layers(edge.data, profile.data)
    return edge, profile


def firewall_local_group_edge() -> tuple[
    FirewallConfigurationModule[Edge], FirewallConfigurationModule[Profile]
]:
    """An edge firewall whose stateful group is local, with ``null`` for one member.

    The anchor ``statefulFirewallSettings`` is the edge's own object, so the
    group is local; ``statefulFirewallSettingsV6`` is a stored ``null``.
    """
    local, profile = firewall_edge()
    local.data.stateful.localize()
    anchor = local.data.model_dump(mode="json", by_alias=True)
    raw = {
        "segments": [{"segment": desc(0, "Global Segment")}],
        "statefulFirewallSettings": anchor["statefulFirewallSettings"],
        "statefulFirewallSettingsV6": None,
    }
    edge = fw(raw, layer=Edge)
    bind_layers(edge.data, profile.data)
    assert edge.data.stateful.is_local
    return edge, profile


@pytest.mark.parametrize("form", ["model_dump", "named_dump"])
@pytest.mark.parametrize(
    "pair",
    [qos_edge, firewall_edge, firewall_local_group_edge],
    ids=["qos", "firewall", "firewall_local_group"],
)
def test_an_edge_module_given_back_plans_nothing(pair: Any, form: str) -> None:
    edge, profile = pair()
    raw = copy.deepcopy(edge.raw_data)
    document = (
        edge.data.model_dump(mode="json")
        if form == "model_dump"
        else edge.data.named_dump()
    )
    _ = edge.data.merge_patch(document)
    plan = plan_module(edge, level=EDGE, profile=profile)
    assert plan.operation == "none"
    assert plan.data == raw


def test_null_given_for_a_stored_null_is_no_change() -> None:
    edge, profile = firewall_edge()
    _ = edge.data.merge_patch({"firewall_logging_enabled": None})
    assert edge.data.firewall_logging_enabled.stored is None
    _ = edge.data.merge_patch({"stateful_firewall_settings_v6": None})
    assert edge.data.stateful_firewall_settings_v6.stored is None
    assert plan_module(edge, level=EDGE, profile=profile).operation == "none"


def test_null_on_a_member_holding_an_object_inherits_the_group() -> None:
    edge, _ = firewall_edge()
    edge.data.stateful.localize()
    assert edge.data.stateful_firewall_settings_v6.is_local
    _ = edge.data.merge_patch({"stateful_firewall_settings_v6": None})
    assert edge.data.stateful_firewall_settings_v6.stored is MISSING
    assert edge.data.stateful_firewall_settings.stored is MISSING


def test_a_flag_key_equal_to_the_stored_flag_is_no_change() -> None:
    edge, profile = qos_edge()
    local, flag_off = (s.cos_mapping for s in edge.data.segments)
    _ = edge.data.merge_patch(
        {
            "segments": {
                "Global Segment": {"cos_mapping": {"override": True}},
                "Guest": {"cos_mapping": {"override": False}},
            }
        }
    )
    assert local.is_local is True
    assert flag_off.is_local is False
    plan = plan_module(edge, level=EDGE, profile=profile)
    assert plan.operation == "none"

    # Beside a changed value, an equal flag key is left out and the value
    # is merged: the flag follows the value.
    _ = edge.data.merge_patch(
        {
            "segments": {
                "Guest": {"cos_mapping": {"override": False, "ls_input_type": "weight"}}
            }
        }
    )
    assert flag_off.is_local is True


@pytest.mark.parametrize(
    ("segment", "flag"), [("Global Segment", False), ("Guest", True)]
)
def test_a_flag_key_that_differs_from_the_stored_flag_is_still_refused(
    segment: str, *, flag: bool
) -> None:
    edge, _ = qos_edge()
    with pytest.raises(
        PatchError, match="is the flag that says whether the edge"
    ) as caught:
        _ = edge.data.merge_patch(
            {"segments": {segment: {"cos_mapping": {"override": flag}}}}
        )
    assert caught.value.path.parts[-2:] == ("cos_mapping", "override")


# --- the default of a key absent when read ----------------------------------


def test_assigning_the_default_to_an_absent_key_is_no_change() -> None:
    raw = {"segments": [{"segment": {"segmentId": 0, "name": "A"}, "rules": []}]}
    base, cur = Root.model_validate(raw), Root.model_validate(raw)
    _ = cur.merge_patch({"logging_enabled": False})
    assert "logging_enabled" not in cur.model_fields_set
    dump = cur.model_dump(mode="json", by_alias=True)
    assert find_lossy_assignments(base, cur, dump, dump) == []

    module = fw(EDGE_RAW, layer=Edge)
    _ = module.data.merge_patch({"inbound": []})
    assert "inbound" not in module.data.model_fields_set
    assert plan_module(module, level=EDGE).operation == "none"


def test_an_assignment_in_python_of_the_default_still_raises() -> None:
    module = fw(EDGE_RAW, layer=Edge)
    module.data.inbound = []
    with pytest.raises(LossyFieldError) as caught:
        _ = plan_module(module, level=EDGE)
    assert caught.value.fields == ["inbound"]


@pytest.mark.parametrize(
    ("raw", "patch", "fields"),
    [
        # A section the edge level does not write.
        (
            {**DS_RAW, "ntp": {"override": True, "enabled": False, "servers": []}},
            {"ntp": {"enabled": True}},
            ["ntp"],
        ),
        # An override flag the section as read lacks.
        (
            {
                **DS_RAW,
                "segments": [
                    {"segment": desc(0, "Global Segment"), "bfd": {"enabled": False}}
                ],
            },
            {"segments": {"Global Segment": {"bfd": {"enabled": True}}}},
            ['segments["Global Segment"].bfd.override'],
        ),
    ],
    ids=["level", "override_flag"],
)
def test_a_different_value_still_raises_when_it_cannot_be_written(
    raw: dict[str, Any], patch: dict[str, Any], fields: list[str]
) -> None:
    module = ds(raw)
    _ = module.data.for_edge()
    _ = module.data.merge_patch(patch)
    with pytest.raises(LossyFieldError) as caught:
        _ = plan_module(module, level=EDGE)
    assert [str(f) for f in caught.value.fields] == fields


# --- an inherited value -----------------------------------------------------

PROFILE_SERVICES: dict[str, Any] = {
    "loggingEnabled": True,
    "ssh": {"enabled": False, "ruleLogicalId": "11111111-1111-4111-8111-111111111111"},
    "localUi": {"enabled": True, "portNumber": 8080},
}


def firewall_pair() -> tuple[
    FirewallConfigurationModule[Edge], FirewallConfigurationModule[Profile]
]:
    """An edge firewall that inherits ``services`` from its profile, bound to it."""
    edge = fw({"segments": [{"segment": desc(0, "Global Segment")}]}, layer=Edge)
    row = make_module_json(
        "firewall",
        {"segments": [], "services": copy.deepcopy(PROFILE_SERVICES)},
        module_id=2,
    )
    profile = FirewallConfigurationModule[Profile].model_validate(row)
    bind_layers(edge.data, profile.data)
    return edge, profile


def test_an_equal_value_leaves_an_inherited_value_inherited() -> None:
    edge, profile = firewall_pair()
    shown = profile.data.services.model_dump(mode="json")
    _ = edge.data.merge_patch({"services": shown})
    assert edge.data.services.is_local is False
    assert edge.data.services.stored is MISSING
    plan = plan_module(edge, level=EDGE, profile=profile)
    assert plan.operation == "none"
    assert plan.overrides_turned_on == ()

    # A part of it, equal, is no change either.
    _ = edge.data.merge_patch({"services": {"ssh": {"enabled": False}}})
    assert edge.data.services.stored is MISSING

    # One value changed: the whole value becomes the edge's own.
    shown["localUi"]["portNumber"] = 8443
    _ = edge.data.merge_patch({"services": shown})
    assert edge.data.services.is_local is True
    plan = plan_module(edge, level=EDGE, profile=profile)
    assert [str(c.path) for c in plan.changes] == ["services"]
    assert plan.data["services"]["localUi"]["portNumber"] == 8443
    # The profile's IDs the patch gave are not the edge's: its copy holds none.
    assert "ruleLogicalId" not in plan.data["services"]["ssh"]
    services = edge.data.services.local
    assert services is not MISSING
    assert services.ssh is not MISSING
    assert services.ssh.rule_logical_id is MISSING


def test_an_empty_object_makes_an_inherited_value_local() -> None:
    # It gives no value to compare: it makes the value the edge's own as it
    # runs, as localize() does.
    edge, profile = firewall_pair()
    _ = edge.data.merge_patch({"services": {}})
    assert edge.data.services.is_local is True
    plan = plan_module(edge, level=EDGE, profile=profile)
    assert [str(c.path) for c in plan.changes] == ["services"]


def test_null_still_inherits_a_local_value_equal_to_the_profiles() -> None:
    edge, profile = firewall_pair()
    edge.data.services.set_local(profile.data.services)
    _ = edge.data.merge_patch({"services": None})
    assert edge.data.services.stored is MISSING


# --- a mask among equal values ----------------------------------------------


def test_an_equal_mask_and_value_mix() -> None:
    module = ds_module()
    bgp = module.data.segments[0].bgp
    assert bgp is not MISSING
    item = bgp.neighbors[0].model_dump(mode="json", by_alias=False)
    item["md5_password"] = HIDDEN
    patch = {
        "segments": {"Global Segment": {"bgp": {"neighbors": {NEIGHBOR_IP: item}}}}
    }

    _ = module.data.merge_patch(patch)

    assert bgp.neighbors[0].md5_password == PASSWORD
    assert plan_module(module).operation == "none"
