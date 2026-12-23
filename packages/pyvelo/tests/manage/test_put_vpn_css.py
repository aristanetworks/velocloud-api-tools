import dataclasses
from typing import Any, Final

import pytest
from lab_stages import WRITE_CHECKS, edited, profile_at, readable
from put_context import desired_at
from pyvelo.config.bindings.cloud_security_get import CLOUD_SECURITY, PROVIDER_REF
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.puts import (
    CLOUD_SECURITY_PUT,
    PROFILE_SEGMENT_PUTS,
    VPN_PUT,
)
from pyvelo.config.bindings.vpn_get import HUB_REF
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.profile import CloudSecurity, Vpn
from pyvelo.config.snapshot import ProfileWire
from wire_approx import differences

HUB: Final = "ut1-hub-1"
SERVICE: Final = "zscaler-arista-demo"
ZSCALER: Final = CloudSecurity(service=SERVICE, deployment="automated")
VPN_OFF: Final = "11-vpn-off"
CSS_OFF: Final = "12-css-off"
SITE_REF: Final = "deviceSettings:css:site"
VNF_REF: Final = "deviceSettings:vnfs:edge"


def spoke(stage: str) -> ProfileWire:
    return profile_at(stage)[0]


def checked(stage: str, name: str) -> ProfileWire:
    return profile_at(stage, name, WRITE_CHECKS)[0]


def settings(wire: ProfileWire) -> Any:
    return wire.modules["deviceSettings"]


def block(wire: ProfileWire, key: str) -> Any:
    return settings(wire)["data"]["segments"][0][key]


def ref(wire: ProfileWire, name: str) -> Any:
    return (settings(wire)["refs"] or {}).get(name)


def put_vpn(wire: ProfileWire, value: Vpn | None, ctx: Desired) -> ProfileWire:
    return VPN_PUT.put(wire, {GLOBAL_SEGMENT: value}, ctx)


def put_css(
    wire: ProfileWire, value: CloudSecurity | None, ctx: Desired
) -> ProfileWire:
    return CLOUD_SECURITY_PUT.put(wire, {GLOBAL_SEGMENT: value}, ctx)


def test_profile_segment_puts_begin_with_vpn_and_cloud_security() -> None:
    assert PROFILE_SEGMENT_PUTS[:2] == (VPN_PUT, CLOUD_SECURITY_PUT)


def test_a_hub_is_listed_by_its_hub_service() -> None:
    written = put_vpn(
        spoke("08-hub-designated"), Vpn(hubs=(HUB,)), desired_at("08-hub-designated")
    )
    expected = block(spoke("09-backhaul"), "vpn")["edgeToEdgeHub"]["vpnHubs"]
    assert block(written, "vpn")["edgeToEdgeHub"]["vpnHubs"] == expected


def test_a_newly_listed_hub_is_named_after_its_hub_service() -> None:
    stage = "08-hub-designated"

    def unlisted(modules: Any) -> None:
        hub_list = modules["deviceSettings"]["data"]["segments"][0]["vpn"]
        hub_list["edgeToEdgeHub"] |= {"enabled": False, "vpnHubs": []}

    written = put_vpn(
        edited(spoke(stage), unlisted), Vpn(hubs=(HUB,)), desired_at(stage)
    )
    assert block(written, "vpn")["edgeToEdgeHub"]["vpnHubs"] == [
        {
            "logicalId": desired_at(stage).edge(HUB).logical_id,
            "name": ref(spoke(stage), HUB_REF)["name"],
            "type": "edgeHub",
        }
    ]
    assert block(written, "vpn")["edgeToEdgeHub"]["enabled"] is True


def test_a_hub_without_hub_service_is_refused() -> None:
    stage = "07-spoke-profile-created"
    with pytest.raises(PutError, match="has no hub service on this profile"):
        put_vpn(spoke(stage), Vpn(hubs=(HUB,)), desired_at(stage))


def test_a_backhaul_hub_needs_a_hub_service_on_the_profile() -> None:
    stage = "38-transport-groups"
    value = Vpn(hubs=(HUB,), backhaul=("ut1-spoke-1",))
    with pytest.raises(
        PutError, match="hub 'ut1-spoke-1' has no hub service on this profile"
    ):
        put_vpn(spoke(stage), value, desired_at(stage))


def test_conditional_backhaul_off_is_stored_false() -> None:
    stage = "33-trunk-native-vlan"
    wire = spoke(stage)
    value = Vpn(hubs=(HUB,), backhaul=(HUB,))
    written = put_vpn(wire, value, desired_at(stage))
    assert block(written, "vpn")["conditionalBackhaul"] is False
    assert block(written, "vpn")["backHaulEdges"] == block(wire, "vpn")["backHaulEdges"]


def test_vpn_off_writes_the_stored_shape() -> None:
    restored = checked(f"{VPN_OFF}.2-restore", "chk-11-sp")
    ctx = desired_at(f"{VPN_OFF}.2-restore", WRITE_CHECKS)
    stored = checked(f"{VPN_OFF}.3-vpn-off-cleared", "chk-11-sp")
    written = put_vpn(restored, None, ctx)
    assert differences(block(stored, "vpn"), block(written, "vpn")) == []
    assert ref(written, HUB_REF) == ref(restored, HUB_REF)


def test_cloud_security_off_writes_the_stored_shape() -> None:
    restored = checked(f"{CSS_OFF}.2-restore", "chk-12-p")
    ctx = desired_at(f"{CSS_OFF}.2-restore", WRITE_CHECKS)
    stored = checked(f"{CSS_OFF}.3-css-off-first-save-shape", "chk-12-p")
    written = put_css(restored, None, ctx)
    assert differences(settings(stored), settings(written)) == []
    assert "config" not in block(written, "css")


def test_cloud_security_names_the_service_and_copies_its_ref() -> None:
    ctx = desired_at("15-css-profile")
    service = ctx.cloud_security_service(SERVICE)
    wire = spoke("14-delete-vlan1")
    written = put_css(wire, ZSCALER, ctx)
    assert block(written, "css")["provider"] == {
        "logicalId": service["logicalId"],
        "ref": PROVIDER_REF,
    }
    row = ref(written, PROVIDER_REF)
    segment = ref(wire, "deviceSettings:segment")
    assert row["data"] == service["data"]
    assert row["enterpriseObjectId"] == service["id"]
    assert (row["configurationId"], row["moduleId"]) == (
        settings(wire)["configurationId"],
        settings(wire)["id"],
    )
    assert (row["segmentLogicalId"], row["segmentObjectId"]) == (
        segment["logicalId"],
        segment["enterpriseObjectId"],
    )


def test_cloud_security_refuses_a_manual_service() -> None:
    ctx = desired_at("15-css-profile")
    service = ctx.cloud_security_service(SERVICE)
    manual = {**service, "data": {"config": {"automateDeployment": False}}}
    ctx = dataclasses.replace(ctx, cloud_security_services={SERVICE: manual})
    with pytest.raises(PutError, match="is not set for automated deployment"):
        put_css(spoke("14-delete-vlan1"), ZSCALER, ctx)


def test_cloud_security_off_removes_only_its_ref() -> None:
    stage = "20-spoke1-css-automation"
    wire = spoke(stage)
    written = put_css(wire, None, desired_at(stage))
    assert ref(written, PROVIDER_REF) is None
    for kept in (HUB_REF, "deviceSettings:segment"):
        assert ref(written, kept) == ref(wire, kept)


def test_a_hub_leaving_both_lists_loses_its_hub_row() -> None:
    stage = "09-backhaul"
    wire = spoke(stage)
    assert block(wire, "vpn")["backHaulEdges"]
    assert ref(wire, HUB_REF)
    written = put_vpn(wire, Vpn(), desired_at(stage))
    assert ref(written, HUB_REF) is None


def test_a_hub_leaving_only_the_backhaul_list_keeps_its_hub_row() -> None:
    stage = "09-backhaul"
    wire = spoke(stage)
    written = put_vpn(wire, Vpn(hubs=(HUB,)), desired_at(stage))
    assert block(written, "vpn")["backHaulEdges"] == []
    assert ref(written, HUB_REF) == ref(wire, HUB_REF)


def test_a_profiles_generated_sites_and_their_refs_are_neither_read_nor_written() -> (
    None
):
    stage = "20-spoke1-css-automation"
    ctx = desired_at(stage)
    site = {"logicalId": "site-1", "data": {"ikeIdType": "FQDN", "pskType": "alpha"}}

    def change(modules: Any) -> None:
        module = modules["deviceSettings"]
        module["data"]["segments"][0]["css"]["sites"] = [site]
        module["refs"] |= {
            SITE_REF: {"logicalId": "site-1", "ref": SITE_REF, "data": {}},
            VNF_REF: {"logicalId": "vnf-1", "ref": VNF_REF, "data": {}},
        }

    wire = edited(spoke(stage), change)
    names = profile_at(stage)[1]
    assert (
        readable(readable(CLOUD_SECURITY.get(wire, names))[GLOBAL_SEGMENT]) == ZSCALER
    )
    written = put_css(wire, ZSCALER, ctx)
    assert block(written, "css")["sites"] == [site]
    assert (ref(written, SITE_REF), ref(written, VNF_REF)) == (
        ref(wire, SITE_REF),
        ref(wire, VNF_REF),
    )
