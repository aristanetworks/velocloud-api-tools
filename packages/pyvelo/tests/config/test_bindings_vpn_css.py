import copy
import dataclasses
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import pytest
from lab_stages import STAGES, readable, snapshot
from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.bindings.cloud_security import CLOUD_SECURITY
from pyvelo.config.bindings.vpn import VPN
from pyvelo.config.load import load_documents
from pyvelo.config.model.profile import CloudSecurity, Vpn
from pyvelo.config.snapshot import ProfileWire

DATA: Final = Path(__file__).parent / "hub_and_spokes"
SEGMENT: Final = "Global Segment"
HUB: Final = "ut1-hub-1"
ZSCALER: Final = CloudSecurity(service="zscaler-arista-demo", deployment="automated")


def profile(stage: str, name: str = "ut1-spoke") -> tuple[ProfileWire, Names]:
    found = snapshot(stage)
    return found.profiles[name], Names.of(found)


def changed(
    stage: str, change: Callable[[Any], None], name: str = "ut1-spoke"
) -> tuple[ProfileWire, Names]:
    wire, names = profile(stage, name)
    modules: Any = copy.deepcopy(dict(wire.modules))
    change(modules["deviceSettings"])
    return ProfileWire(wire.record, modules), names


def with_services(stage: str, change: Callable[[Any], None]) -> Names:
    found = snapshot(stage)
    services: Any = copy.deepcopy(list(found.services))
    change(services)
    return Names.of(dataclasses.replace(found, services=tuple(services)))


def vpn(wire_names: tuple[ProfileWire, Names]) -> object:
    return readable(VPN.get(*wire_names)).get(SEGMENT)


def cloud_security(wire_names: tuple[ProfileWire, Names]) -> object:
    return readable(CLOUD_SECURITY.get(*wire_names)).get(SEGMENT)


def segment(modules: Any) -> Any:
    return modules["data"]["segments"][0]


def test_the_hub_profile_has_no_vpn_before_cloud_vpn() -> None:
    assert VPN.get(*profile("05-hub-edge-ge4-bgp", "ut1-hub")) == {}


def test_cloud_vpn_on_the_hub_profile_reads_as_vpn_with_no_hubs() -> None:
    assert vpn(profile("06-hub-cloud-vpn", "ut1-hub")) == Vpn()


def test_a_listed_hub_reads_by_edge_name() -> None:
    assert vpn(profile("08-hub-designated")) == Vpn(hubs=(HUB,))


def test_backhaul_and_conditional_backhaul() -> None:
    assert vpn(profile("09-backhaul")) == Vpn(
        hubs=(HUB,), backhaul=(HUB,), conditional_backhaul=True
    )


def test_the_last_stage_reads_the_vpn_and_cloud_security_the_files_state() -> None:
    files = load_documents(DATA).profiles
    stage = STAGES[-1]
    for name in ("ut1-hub", "ut1-spoke"):
        stated = files[name].segments[SEGMENT]
        assert vpn(profile(stage, name)) == stated.vpn
        assert cloud_security(profile(stage, name)) == stated.cloud_security


def test_a_hub_entry_for_an_unknown_edge_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["vpn"]["edgeToEdgeHub"]["vpnHubs"][0]["logicalId"] = "nope"

    assert vpn(changed("09-backhaul", change)) == Unrepresentable(
        "VPN hub: no edge has logicalId 'nope'"
    )


def test_a_backhaul_entry_for_an_unknown_edge_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["vpn"]["backHaulEdges"][0]["logicalId"] = "nope"

    assert vpn(changed("09-backhaul", change)) == Unrepresentable(
        "VPN backhaul: no edge has logicalId 'nope'"
    )


def test_a_hub_entry_of_another_type_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["vpn"]["edgeToEdgeHub"]["vpnHubs"][0]["type"] = "dataCenter"

    assert vpn(changed("09-backhaul", change)) == Unrepresentable(
        'VPN hub: type is "dataCenter", not "edgeHub"'
    )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            lambda hub: hub.update(logicalId=["x"]),
            "logicalId: Input should be a valid string",
        ),
        (lambda hub: hub.pop("logicalId"), "logicalId: Field required"),
    ],
)
def test_a_hub_entry_of_another_shape_is_unrepresentable(
    change: Callable[[Any], object], reason: str
) -> None:
    def edit(modules: Any) -> None:
        change(segment(modules)["vpn"]["edgeToEdgeHub"]["vpnHubs"][0])

    assert vpn(changed("09-backhaul", edit)) == Unrepresentable(f"VPN hub: {reason}")


def test_listed_hubs_with_the_hub_list_off_are_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["vpn"]["edgeToEdgeHub"]["enabled"] = False

    assert vpn(changed("09-backhaul", change)) == Unrepresentable(
        "VPN edgeToEdgeHub: enabled is false, not true"
    )


def test_branch_isolation_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["vpn"]["edgeToEdgeDetail"]["isolation"]["enabled"] = True

    assert vpn(changed("09-backhaul", change)) == Unrepresentable(
        'VPN edgeToEdgeDetail: isolation is {"enabled": true}, not {"enabled": false}'
    )


def test_branch_to_branch_vpn_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["vpn"]["edgeToEdge"] = True

    assert vpn(changed("06-hub-cloud-vpn", change, "ut1-hub")) == Unrepresentable(
        "VPN: edgeToEdge is true, not false"
    )


def test_a_missing_conditional_backhaul_reads_as_false() -> None:
    def change(modules: Any) -> None:
        del segment(modules)["vpn"]["conditionalBackhaul"]

    assert vpn(changed("09-backhaul", change)) == Vpn(hubs=(HUB,), backhaul=(HUB,))


def test_backhaul_through_a_hub_without_the_role_is_unrepresentable() -> None:
    def change(services: Any) -> None:
        services[0]["data"]["roles"]["backHaulEdge"] = False

    wire, _ = profile("09-backhaul")
    names = with_services("09-backhaul", change)
    assert vpn((wire, names)) == Unrepresentable(
        "hub 'ut1-hub-1' service roles: backHaulEdge is false, not true"
    )


def test_a_backhaul_role_without_backhaul_listed_is_unrepresentable() -> None:
    def change(services: Any) -> None:
        services[0]["data"]["roles"]["backHaulEdge"] = True

    wire, _ = profile("08-hub-designated")
    names = with_services("08-hub-designated", change)
    assert vpn((wire, names)) == Unrepresentable(
        "hub 'ut1-hub-1' service roles: backHaulEdge is true, not false"
    )


def test_a_hub_whose_service_is_no_hub_is_unrepresentable() -> None:
    def change(services: Any) -> None:
        services[0]["data"]["roles"]["edgeHub"] = False

    wire, _ = profile("08-hub-designated")
    names = with_services("08-hub-designated", change)
    assert vpn((wire, names)) == Unrepresentable(
        "hub 'ut1-hub-1' service roles: edgeHub is false, not true"
    )


def test_a_hub_with_no_hub_service_is_unrepresentable() -> None:
    def change(services: Any) -> None:
        services[:] = [s for s in services if s["type"] != "edgeHub"]

    wire, _ = profile("09-backhaul")
    names = with_services("09-backhaul", change)
    assert vpn((wire, names)) == Unrepresentable("hub 'ut1-hub-1' has no hub service")


def test_a_hub_service_of_another_profile_is_not_read() -> None:
    found = snapshot("26-delete-address-group")
    assert len([s for s in found.services if s["type"] == "edgeHub"]) == 2
    wire, names = found.profiles["ut1-spoke"], Names.of(found)
    assert vpn((wire, names)) == Vpn(
        hubs=(HUB,), backhaul=(HUB,), conditional_backhaul=True
    )


def test_no_profile_in_any_stage_has_unreadable_vpn_or_cloud_security() -> None:
    for stage in STAGES:
        found = snapshot(stage)
        names = Names.of(found)
        for wire in found.profiles.values():
            for binding in (VPN, CLOUD_SECURITY):
                results = readable(binding.get(wire, names)).values()
                assert not any(isinstance(r, Unrepresentable) for r in results), stage


@pytest.mark.parametrize("stage", ["07-spoke-profile-created", "14-delete-vlan1"])
def test_a_profile_without_cloud_security_reads_none(stage: str) -> None:
    assert CLOUD_SECURITY.get(*profile(stage)) == {}


@pytest.mark.parametrize("stage", ["15-css-profile", "20-spoke1-css-automation"])
def test_cloud_security_reads_the_service_by_name(stage: str) -> None:
    assert cloud_security(profile(stage)) == ZSCALER


def test_css_with_a_non_default_tunnel_setting_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["css"]["config"]["redirect"] = "all"

    assert cloud_security(changed("15-css-profile", change)) == Unrepresentable(
        'cloud security config: redirect is "all", not "policy"'
    )


def test_css_with_manual_deployment_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        ref = modules["refs"]["deviceSettings:css:provider"]
        ref["data"]["config"]["automateDeployment"] = False

    assert cloud_security(changed("15-css-profile", change)) == Unrepresentable(
        "cloud security: manual deployment is not supported yet"
    )


def test_css_naming_an_unknown_service_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["css"]["provider"]["logicalId"] = "nope"

    assert cloud_security(changed("15-css-profile", change)) == Unrepresentable(
        "cloud security: no service with logicalId 'nope'"
    )


def test_a_hub_entry_with_an_unknown_key_is_unrepresentable() -> None:
    def change(modules: Any) -> None:
        segment(modules)["vpn"]["edgeToEdgeHub"]["vpnHubs"][0]["id"] = "x"

    assert vpn(changed("09-backhaul", change)) == Unrepresentable("VPN hub: has key id")
