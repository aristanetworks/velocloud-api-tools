import copy
from datetime import timedelta
from ipaddress import IPv4Interface
from typing import Any, Final

import pytest
from fill_helpers import row_named, rows_by_name
from lab_stages import edited, profile_at, readable
from port_settings import (
    ROLE_KEYS,
    SETTING_CASES,
    SETTING_IDS,
    SettingCase,
    source_check,
    stating,
    with_case,
)
from put_context import desired_at
from pyvelo.core.json import ABSENT, Json, Value, dig
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.interfaces_get import INTERFACES
from pyvelo.manage.bindings.interfaces_put import put_models
from pyvelo.manage.bindings.puts import INTERFACES_PUT, VLANS_PUT
from pyvelo.manage.bindings.vlan_dhcp_get import DhcpPool, dhcp_pool
from pyvelo.manage.bindings.vlans_get import VLANS, networks
from pyvelo.manage.bindings.vlans_put import put_vlans
from pyvelo.manage.model.common import GLOBAL_SEGMENT, lan_ports
from pyvelo.manage.model.profile import (
    Access,
    Disabled,
    Interface,
    ModelSettings,
    RoutedLan,
    RoutedPort,
    RoutedWan,
    Trunk,
)
from pyvelo.manage.model.vlan import DhcpServer, PerEdge, Shared, Vlan
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire.routed_rows import WanOverlay
from pyvelo.wire.row_tables import ROUTED_ROW, meanings
from row_values import Changes, with_values
from wire_approx import differences

POOL_KEYS: Final = ("netmask", "baseDhcpAddr", "numDhcpAddr")
DAY: Final = DhcpServer(mode="server", lease=timedelta(days=1))


def spoke(stage: str, name: str = "ut1-spoke") -> ProfileWire:
    return profile_at(stage, name)[0]


def vlans_at(stage: str, name: str = "ut1-spoke") -> dict[int, Vlan]:
    return readable(VLANS.get(*profile_at(stage, name)))


def models_at(stage: str, name: str = "ut1-spoke") -> dict[str, ModelSettings]:
    return readable(INTERFACES.get(*profile_at(stage, name)))


def data(wire: ProfileWire) -> Any:
    return wire.modules["deviceSettings"]["data"]


def network(wire: ProfileWire, name: str) -> dict[str, Json]:
    return row_named(networks(wire), name)


def ports(wire: ProfileWire, path: str, family: str = "edge6X0") -> dict[str, Any]:
    block = data(wire)["models"][family]
    rows = block["lan"]["interfaces"] if path == "switched" else block[path]
    return rows_by_name(rows)


def with_port(
    stage: str, port: str, mode: Interface, name: str = "ut1-spoke"
) -> dict[str, ModelSettings]:
    found = models_at(stage, name)
    interfaces = {**found["edge6X0"].interfaces, port: mode}
    return {**found, "edge6X0": ModelSettings(interfaces=interfaces)}


def test_models_put_skips_a_vlan_row_without_a_name() -> None:
    wire = spoke("17-spoke-edges")
    nameless = edited(
        wire, lambda m: m["deviceSettings"]["data"]["lan"]["networks"][0].pop("name")
    )
    with pytest.raises(PutError, match="VLAN 10 has no row"):
        put_models(nameless, models_at("17-spoke-edges"), desired_at("17-spoke-edges"))


def test_models_put_ignores_a_true_vlan_id() -> None:
    wire = spoke("17-spoke-edges")
    one = edited(
        wire,
        lambda m: m["deviceSettings"]["data"]["lan"]["networks"][0].update(vlanId=True),
    )
    with pytest.raises(PutError, match="VLAN 10 has no row"):
        put_models(one, models_at("17-spoke-edges"), desired_at("17-spoke-edges"))


def test_changing_a_lease_patches_only_the_lease() -> None:
    wire = spoke("10-vlans")
    value = vlans_at("10-vlans")
    hour = DhcpServer(mode="server", lease=timedelta(hours=1))
    value[10] = value[10].model_copy(update={"dhcp": hour})
    written = put_vlans(wire, value, desired_at("10-vlans"))
    assert differences(data(wire), data(written)) == [
        "lan.networks.1.dhcp.leaseTimeSeconds"
    ]


def test_renaming_a_vlan_keeps_its_row() -> None:
    wire = spoke("10-vlans")
    value = vlans_at("10-vlans")
    value[10] = value[10].model_copy(update={"name": "office"})
    written = put_vlans(wire, value, desired_at("10-vlans"))
    assert differences(data(wire), data(written)) == ["lan.networks.1.name"]
    assert network(written, "office")["multicast"] == network(wire, "corp")["multicast"]


def test_vlans_that_trade_names_keep_their_rows() -> None:
    wire = spoke("10-vlans")
    value = vlans_at("10-vlans")
    value[10] = value[10].model_copy(update={"name": "guest"})
    value[20] = value[20].model_copy(update={"name": "corp"})
    written = put_vlans(wire, value, desired_at("10-vlans"))
    assert differences(data(wire), data(written)) == [
        "lan.networks.1.name",
        "lan.networks.2.name",
    ]


def test_a_port_on_a_vlan_named_like_another_id_is_written_back_unchanged() -> None:
    stage = "13-ge1-off-vlan1"
    wire = edited(
        spoke(stage),
        lambda m: row_named(
            m["deviceSettings"]["data"]["lan"]["networks"], "corp"
        ).update(name="20"),
    )
    ctx = desired_at(stage)
    models = readable(INTERFACES.get(wire, ctx.names))
    assert models["edge6X0"].interfaces["GE1"] == Access(mode="access", vlan=10)
    assert differences(data(wire), data(put_models(wire, models, ctx))) == []


@pytest.mark.parametrize(
    ("length", "netmask", "base", "count"),
    [
        (24, "255.255.255.0", 13, 242),
        (23, "255.255.254.0", 13, 498),
        (25, "255.255.255.128", 13, 114),
        (28, "255.255.255.240", 8, 7),
        (30, "255.255.255.252", 2, 1),
    ],
)
def test_dhcp_pool_by_prefix(length: int, netmask: str, base: int, count: int) -> None:
    assert dhcp_pool(length) == DhcpPool(netmask, base, count, 10)


@pytest.mark.parametrize("length", [31, 32])
def test_a_prefix_with_no_host_range_has_no_pool(length: int) -> None:
    with pytest.raises(ValueError, match=f"/{length}"):
        dhcp_pool(length)


@pytest.mark.parametrize("length", [25, 28, 30])
def test_vlan_put_writes_the_pool_its_prefix_takes(length: int) -> None:
    wire = spoke("10-vlans")
    value = {
        **vlans_at("10-vlans"),
        100: Vlan(
            name="pe",
            addressing=PerEdge(mode="per_edge", prefix_length=length),
            dhcp=DAY,
            advertise=True,
        ),
        101: Vlan(
            name="sh",
            addressing=Shared(
                mode="shared", address=IPv4Interface(f"10.1.0.1/{length}")
            ),
            dhcp=DAY,
            advertise=True,
        ),
    }
    written = put_vlans(wire, value, desired_at("10-vlans"))
    pool = dhcp_pool(length)
    for name in ("pe", "sh"):
        row = network(written, name)
        assert [row[key] for key in POOL_KEYS] == [pool.netmask, pool.base, pool.count]
    assert VLANS.get(written, profile_at("10-vlans")[1]) == value


def test_a_24_vlan_is_written_as_the_ui_does() -> None:
    written = put_vlans(
        spoke("09-backhaul"), vlans_at("10-vlans"), desired_at("10-vlans")
    )
    for name in ("corp", "guest", "voice"):
        assert network(written, name) == network(spoke("10-vlans"), name)


def test_changing_a_prefix_moves_the_pool_with_it() -> None:
    wire = spoke("10-vlans")
    value = vlans_at("10-vlans")
    narrow = PerEdge(mode="per_edge", prefix_length=28)
    value[10] = value[10].model_copy(update={"addressing": narrow})
    written = put_vlans(wire, value, desired_at("10-vlans"))
    before, after = network(wire, "corp"), network(written, "corp")
    assert {
        k for k in before.keys() | after.keys() if before.get(k) != after.get(k)
    } == {*POOL_KEYS}


def test_vlan_put_touches_no_port_row() -> None:
    wire = spoke("14-delete-vlan1")
    written = put_vlans(wire, {}, desired_at("14-delete-vlan1"))
    assert data(written)["models"] == data(wire)["models"]


def test_port_made_routed_leaves_no_switched_row() -> None:
    wire = spoke("02-hub-profile-created", "ut1-hub")
    value = models_at("03-hub-ge4-routed", "ut1-hub")
    written = put_models(wire, value, desired_at("02-hub-profile-created"))
    for port in ("GE1", "GE2"):
        assert port in ports(written, "routedInterfaces")
        assert port not in ports(written, "switched")


def test_routed_port_changing_role_is_written_as_the_ui_does() -> None:
    wire = spoke("02-hub-profile-created", "ut1-hub")
    value = models_at("03-hub-ge4-routed", "ut1-hub")
    written = put_models(wire, value, desired_at("02-hub-profile-created"))
    after = ports(spoke("03-hub-ge4-routed", "ut1-hub"), "routedInterfaces")["GE4"]
    row = ports(written, "routedInterfaces")["GE4"]
    assert ports(wire, "routedInterfaces")["GE4"]["wanOverlay"] == "AUTO_DISCOVERED"
    assert differences(row, after) == []


HUB_STAGE: Final = "03-hub-ge4-routed"


def wan_dhcp(overlay: WanOverlay) -> RoutedPort:
    return RoutedWan(mode="wan", addressing="dhcp", advertise=False, overlay=overlay)


def overlay_written(wire: ProfileWire, overlay: WanOverlay) -> ProfileWire:
    value = with_port(HUB_STAGE, "GE1", wan_dhcp(overlay), "ut1-hub")
    return put_models(wire, value, desired_at(HUB_STAGE))


def test_a_user_defined_overlay_changes_only_the_overlay_and_reads_back() -> None:
    wire = spoke(HUB_STAGE, "ut1-hub")
    written = overlay_written(wire, "user_defined")
    before = ports(wire, "routedInterfaces")["GE1"]
    after = ports(written, "routedInterfaces")["GE1"]
    assert after == before | {"wanOverlay": "USER_DEFINED"}
    assert after["v6Detail"]["wanOverlay"] == "AUTO_DISCOVERED"
    found = readable(INTERFACES.get(written, desired_at(HUB_STAGE).names))
    assert found["edge6X0"].interfaces["GE1"] == wan_dhcp("user_defined")


def test_an_overlay_set_back_to_auto_detected_restores_the_row() -> None:
    wire = spoke(HUB_STAGE, "ut1-hub")
    back = overlay_written(overlay_written(wire, "user_defined"), "auto_detected")
    assert ports(back, "routedInterfaces") == ports(wire, "routedInterfaces")


LAN_DHCP: Final = RoutedLan(
    mode="lan", addressing="dhcp", advertise=True, segment=GLOBAL_SEGMENT
)
UNCHANGED: Final[Changes] = {}
STATED_KEYS: Final = ("advertise", *ROLE_KEYS)


def stated_keys_written_over(
    lacking: Value, port: str, mode: RoutedPort
) -> dict[str, Json]:
    wire = spoke(HUB_STAGE, "ut1-hub")
    stored = with_values(
        ports(wire, "routedInterfaces")[port], {(key,): lacking for key in STATED_KEYS}
    )

    def change(modules: Any) -> None:
        block = modules["deviceSettings"]["data"]["models"]["edge6X0"]
        rows = block["routedInterfaces"]
        rows[rows.index(row_named(rows, port))] = stored

    value = with_port(HUB_STAGE, port, mode, "ut1-hub")
    written = put_models(edited(wire, change), value, desired_at(HUB_STAGE))
    found = readable(INTERFACES.get(written, desired_at(HUB_STAGE).names))
    assert found["edge6X0"].interfaces[port] == mode
    return {
        key: value
        for key, value in ports(written, "routedInterfaces")[port].items()
        if key in STATED_KEYS
    }


@pytest.mark.parametrize("lacking", [ABSENT, None], ids=["absent", "null"])
def test_a_port_write_states_the_keys_whose_absence_means_another_value(
    lacking: Value,
) -> None:
    assert stated_keys_written_over(lacking, "GE4", LAN_DHCP) == {
        "advertise": True,
        "natDirect": False,
        "edgeToEdgeEncryption": False,
        "underlayAccounting": False,
    }


@pytest.mark.parametrize(
    ("lacking", "kept"),
    [
        (ABSENT, {}),
        (None, dict.fromkeys(STATED_KEYS)),
    ],
    ids=["absent", "null"],
)
def test_a_port_write_sets_only_the_key_whose_absence_has_no_meaning(
    lacking: Value, kept: dict[str, Json]
) -> None:
    static = RoutedWan(mode="wan", addressing="static", advertise=False)
    written = stated_keys_written_over(lacking, "GE3", static)
    assert written == kept | {"natDirect": True}


@pytest.mark.parametrize(
    "port", [LAN_DHCP, wan_dhcp("auto_detected")], ids=["lan", "wan"]
)
@pytest.mark.parametrize("case", SETTING_CASES, ids=SETTING_IDS)
def test_a_port_setting_reads_back_as_written(
    port: RoutedPort, case: SettingCase
) -> None:
    stated = with_case(port, case)
    row = hub_port_written("GE3", stated)
    meant = meanings(row, ROUTED_ROW)
    assert {path: dig(meant, *path) for path in case.wire} == case.wire


LAGS: Final = ("LAG1", "LAG2")


def hub_port_written(
    port: str, mode: RoutedPort, stored: Changes = UNCHANGED
) -> dict[str, Json]:
    def change(modules: Any) -> None:
        block = modules["deviceSettings"]["data"]["models"]["edge6X0"]
        rows = block["routedInterfaces"]
        row = row_named(rows, port)
        rows[rows.index(row)] = with_values(row, stored)

    wire = edited(spoke(HUB_STAGE, "ut1-hub"), change)
    value = with_port(HUB_STAGE, port, mode, "ut1-hub")
    written = put_models(wire, value, desired_at(HUB_STAGE))
    found = readable(INTERFACES.get(written, desired_at(HUB_STAGE).names))
    assert found["edge6X0"].interfaces[port] == mode
    return ports(written, "routedInterfaces")[port]


UNTRUSTED_LOOSE: Final = source_check("LOOSE", trusted=False)
TRUSTED_SPECIFIC: Final = source_check("SPECIFIC", trusted=True)
SPECIFIC: Final = source_check("SPECIFIC", trusted=False)
NO_CHECK: Final[Changes] = {("trusted",): ABSENT, ("rpf",): ABSENT}
LOOSE: Final = source_check("LOOSE", trusted=True)
DISABLED: Final = source_check("DISABLED", trusted=True)
SOURCE_CHECKS: Final[dict[str, tuple[Changes, str, Changes]]] = {
    "untrusted loose becomes specific": (UNTRUSTED_LOOSE, "specific", SPECIFIC),
    "trusted specific loses its trust": (TRUSTED_SPECIFIC, "specific", SPECIFIC),
    "no keys to loose": (NO_CHECK, "loose", LOOSE),
    "loose stays": (LOOSE, "loose", LOOSE),
    "untrusted loose to loose": (UNTRUSTED_LOOSE, "loose", LOOSE),
    "untrusted loose to disabled": (UNTRUSTED_LOOSE, "disabled", DISABLED),
    "trusted specific to loose": (TRUSTED_SPECIFIC, "loose", LOOSE),
    "loose to specific": (LOOSE, "specific", SPECIFIC),
    "disabled to specific": (DISABLED, "specific", SPECIFIC),
}


@pytest.mark.parametrize(
    "usual", [LAN_DHCP, wan_dhcp("auto_detected")], ids=["lan", "wan"]
)
@pytest.mark.parametrize(
    ("stored", "rpf", "written"), SOURCE_CHECKS.values(), ids=SOURCE_CHECKS
)
def test_an_edited_port_stores_the_source_check_it_states(
    usual: RoutedPort, stored: Changes, rpf: str, written: Changes
) -> None:
    port = "GE4" if usual.mode == "lan" else "GE3"
    row = hub_port_written(port, stating(usual, rpf=rpf, dns_proxy=True), stored)
    assert row["dnsProxy"] is True
    assert {path: dig(row, *path) for path in written} == written


@pytest.mark.parametrize(
    ("stored", "written"),
    [
        (NO_CHECK, {}),
        ({("trusted",): True, ("rpf",): ABSENT}, {"trusted": False}),
        ({("trusted",): ABSENT, ("rpf",): "LOOSE"}, {"rpf": "SPECIFIC"}),
        (
            {("trusted",): None, ("rpf",): "LOOSE"},
            {"trusted": None, "rpf": "SPECIFIC"},
        ),
    ],
    ids=["neither", "no rpf", "no trusted", "null trusted"],
)
def test_an_edited_port_gains_no_source_check_key(
    stored: Changes, written: dict[str, Json]
) -> None:
    mode = stating(wan_dhcp("auto_detected"), dns_proxy=True)
    row = hub_port_written("GE3", mode, stored)
    assert {key: row[key] for key in ("trusted", "rpf") if key in row} == written


@pytest.mark.parametrize("stored", [UNTRUSTED_LOOSE, TRUSTED_SPECIFIC])
def test_a_source_check_stored_another_way_is_not_written(stored: Changes) -> None:
    before = ports(spoke(HUB_STAGE, "ut1-hub"), "routedInterfaces")["GE3"]
    row = hub_port_written("GE3", wan_dhcp("auto_detected"), stored)
    assert row == with_values(before, stored)


def test_lldp_turned_on_keeps_the_other_layer_2_settings() -> None:
    before = ports(spoke(HUB_STAGE, "ut1-hub"), "routedInterfaces")["GE3"]
    row = hub_port_written(
        "GE3", stating(wan_dhcp("auto_detected"), lldp=True), {("l2", "lldp"): None}
    )
    assert row == with_values(before, {("l2", "lldp"): {"enabled": True}})


def test_a_port_whose_lldp_is_no_object_is_not_written() -> None:
    lldp = stating(wan_dhcp("auto_detected"), lldp=True)
    with pytest.raises(PutError) as refused:
        _ = hub_port_written("GE3", lldp, {("l2", "lldp"): True})
    assert str(refused.value) == "port GE3: l2.lldp of the profile's row is no object"


def test_a_port_row_that_lacks_lldp_gets_it_when_turned_on() -> None:
    lldp = stating(wan_dhcp("auto_detected"), lldp=True)
    row = hub_port_written("GE3", lldp, {("l2", "lldp"): ABSENT})
    assert dig(row, "l2", "lldp") == {"enabled": True}


def test_a_role_change_moves_the_settings_the_file_leaves_out() -> None:
    lan = stating(LAN_DHCP, underlay_accounting=True, description="to the core")
    row = hub_port_written("GE3", lan)
    assert [row[key] for key in ROLE_KEYS] == [False, False, True]
    back = hub_port_written("GE4", stating(wan_dhcp("auto_detected"), nat_direct=False))
    assert [back[key] for key in ROLE_KEYS] == [False, True, True]


def test_a_write_leaves_the_profiles_lag_rows_as_stored() -> None:
    def change(modules: Any) -> None:
        rows = modules["deviceSettings"]["data"]["models"]["edge6X0"]
        row_named(rows["routedInterfaces"], "LAG1")["disabled"] = True
        del row_named(rows["routedInterfaces"], "LAG2")["lacp"]

    wire = edited(spoke(HUB_STAGE, "ut1-hub"), change)
    value = with_port(HUB_STAGE, "GE3", LAN_DHCP, "ut1-hub")
    before = ports(wire, "routedInterfaces")
    after = ports(put_models(wire, value, desired_at(HUB_STAGE)), "routedInterfaces")
    assert after["GE3"] != before["GE3"]
    assert [after[lag] for lag in LAGS] == [before[lag] for lag in LAGS]


def with_edge510_port(
    wire: ProfileWire, port: str, mode: Interface
) -> dict[str, ModelSettings]:
    found = readable(INTERFACES.get(wire, desired_at("10-vlans").names))
    interfaces = {**found["edge510"].interfaces, port: mode}
    return {**found, "edge510": ModelSettings(interfaces=interfaces)}


def test_enabling_a_disabled_port_as_the_other_kind_needs_a_template() -> None:
    wire = edited(
        spoke("10-vlans"),
        lambda m: row_named(
            m["deviceSettings"]["data"]["models"]["edge510"]["routedInterfaces"], "GE3"
        ).update(disabled=True),
    )
    value = with_edge510_port(wire, "GE3", Access(mode="access", vlan=10))
    message = "models.edge510 GE3: changing a port between switched and routed"
    with pytest.raises(PutError, match=f"^{message} is not supported yet$"):
        INTERFACES_PUT.put(wire, value, desired_at("10-vlans"))


def test_a_routed_role_change_without_a_template_is_refused() -> None:
    wire = spoke("10-vlans")
    before = copy.deepcopy(wire)
    lan = RoutedLan(
        mode="lan",
        addressing="dhcp",
        advertise=True,
        segment=GLOBAL_SEGMENT,
    )
    value = with_edge510_port(wire, "GE3", lan)
    message = "models.edge510 GE3: changing a routed port between LAN and WAN"
    with pytest.raises(PutError, match=f"^{message} is not supported yet$"):
        INTERFACES_PUT.put(wire, value, desired_at("10-vlans"))
    assert wire == before
    assert ports(wire, "routedInterfaces", "edge510")["GE3"]["wanOverlay"] == (
        "AUTO_DISCOVERED"
    )


def test_port_made_switched_leaves_no_routed_row() -> None:
    value = with_port("12-ge2-trunk", "GE3", Access(mode="access", vlan=10))
    written = put_models(spoke("12-ge2-trunk"), value, desired_at("12-ge2-trunk"))
    assert "GE3" not in ports(written, "routedInterfaces")
    assert ports(written, "switched")["GE3"]["vlanIds"] == [10]


def test_trunk_native_vlan_writes_its_vlan_id() -> None:
    trunk = Trunk(mode="trunk", vlans=(10, 20, 30), untagged=30)
    value = with_port("32-baseline-s3a", "GE2", trunk)
    written = put_models(spoke("32-baseline-s3a"), value, desired_at("32-baseline-s3a"))
    row = ports(written, "switched")["GE2"]
    assert (row["untaggedVlan"], row["vlanIds"]) == (30, [10, 20, 30])


def test_access_port_has_no_untagged_key() -> None:
    value = with_port("33-trunk-native-vlan", "GE2", Access(mode="access", vlan=10))
    stage = "33-trunk-native-vlan"
    row = ports(put_models(spoke(stage), value, desired_at(stage)), "switched")["GE2"]
    assert "untaggedVlan" not in row
    assert row["vlanIds"] == [10]


def test_new_vlan_on_trunk_in_one_write() -> None:
    stage = "33-trunk-native-vlan"
    ctx = desired_at(stage)
    vlans = {
        **vlans_at(stage),
        50: Vlan(
            name="data",
            addressing=PerEdge(mode="per_edge", prefix_length=24),
            dhcp=DAY,
            advertise=True,
        ),
    }
    trunk = Trunk(mode="trunk", vlans=(10, 20, 30, 50), untagged=30)
    models = with_port(stage, "GE2", trunk)
    written = INTERFACES_PUT.put(VLANS_PUT.put(spoke(stage), vlans, ctx), models, ctx)
    assert network(written, "data")["vlanId"] == 50
    assert ports(written, "switched")["GE2"]["vlanIds"] == [10, 20, 30, 50]
    with pytest.raises(PutError, match="VLAN 50 has no row"):
        INTERFACES_PUT.put(spoke(stage), models, ctx)


def test_a_family_the_profile_lacks_is_refused() -> None:
    disabled = Disabled(mode="disabled")
    edge840 = ModelSettings(interfaces=dict.fromkeys(lan_ports("edge840"), disabled))
    value = {**models_at("11-spoke-prune-models"), "edge840": edge840}
    stage = "11-spoke-prune-models"
    with pytest.raises(PutError, match="edge840"):
        put_models(spoke(stage), value, desired_at(stage))


@pytest.mark.parametrize("which", ["vlans", "models"])
def test_unmodelled_rows_are_kept(which: str) -> None:
    stage = "14-delete-vlan1"
    wire, ctx = spoke(stage), desired_at(stage)
    off = ModelSettings(
        interfaces=dict.fromkeys(lan_ports("edge6X0"), Disabled(mode="disabled"))
    )
    written = (
        put_vlans(wire, {}, ctx)
        if which == "vlans"
        else put_models(wire, {"edge6X0": off}, ctx)
    )
    for port in ("WLAN1", "WLAN2"):
        assert ports(written, "switched")[port] == ports(wire, "switched")[port]
