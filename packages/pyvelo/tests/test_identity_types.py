"""Tests for identity key types (frozen dataclasses) and identity dataclasses."""

import uuid
from dataclasses import dataclass

import pytest
from pyvelo.core import identity
from pyvelo.core.identity import (
    AddressGroupId,
    AddressGroupIdentity,
    AddressGroupLogicalId,
    AddressGroupName,
    ApplicationId,
    ApplicationIdentity,
    ApplicationName,
    EdgeId,
    EdgeIdentity,
    EdgeLogicalId,
    EdgeName,
    HubIdentity,
    HubLogicalId,
    IdentityKey,
    LicenseId,
    LicenseIdentity,
    LicenseName,
    LicenseSku,
    ProfileId,
    ProfileIdentity,
    ProfileName,
    SegmentId,
    SegmentIdentity,
    SegmentLogicalId,
    SegmentName,
    SegmentObjectId,
    ServiceGroupId,
    ServiceGroupIdentity,
    ServiceGroupLogicalId,
    ServiceGroupName,
)


class TestKeyTypes:
    """Key types are frozen dataclasses with a .value field.

    And with an .identity_type ClassVar.
    """

    def test_segment_id_is_frozen_dataclass(self) -> None:
        sid = SegmentId(42)
        assert sid.value == 42
        with pytest.raises(AttributeError):
            sid.value = 99  # pyright: ignore[reportAttributeAccessIssue]

    def test_segment_id_not_int(self) -> None:
        sid = SegmentId(42)
        assert not isinstance(sid, int)

    def test_segment_id_identity_type(self) -> None:
        assert SegmentId.identity_type is SegmentIdentity

    def test_segment_object_id(self) -> None:
        soid = SegmentObjectId(100)
        assert soid.value == 100
        assert SegmentObjectId.identity_type is SegmentIdentity

    def test_segment_logical_id(self) -> None:
        u = uuid.uuid4()
        slid = SegmentLogicalId(u)
        assert slid.value == u
        assert SegmentLogicalId.identity_type is SegmentIdentity

    def test_segment_name(self) -> None:
        sn = SegmentName("Global Segment")
        assert sn.value == "Global Segment"
        assert SegmentName.identity_type is SegmentIdentity

    def test_edge_id(self) -> None:
        eid = EdgeId(1)
        assert eid.value == 1
        assert EdgeId.identity_type is EdgeIdentity

    def test_edge_logical_id(self) -> None:
        u = uuid.uuid4()
        elid = EdgeLogicalId(u)
        assert elid.value == u
        assert EdgeLogicalId.identity_type is EdgeIdentity

    def test_edge_name(self) -> None:
        en = EdgeName("Branch-NYC")
        assert en.value == "Branch-NYC"
        assert EdgeName.identity_type is EdgeIdentity

    def test_profile_id(self) -> None:
        pid = ProfileId(10)
        assert pid.value == 10
        assert ProfileId.identity_type is ProfileIdentity

    def test_profile_name(self) -> None:
        pn = ProfileName("Default")
        assert pn.value == "Default"
        assert ProfileName.identity_type is ProfileIdentity

    def test_application_id(self) -> None:
        aid = ApplicationId(42)
        assert aid.value == 42
        assert ApplicationId.identity_type is ApplicationIdentity

    def test_application_name(self) -> None:
        an = ApplicationName("Zoom")
        assert an.value == "Zoom"
        assert ApplicationName.identity_type is ApplicationIdentity

    def test_address_group_id(self) -> None:
        agid = AddressGroupId(5)
        assert agid.value == 5
        assert AddressGroupId.identity_type is AddressGroupIdentity

    def test_address_group_logical_id(self) -> None:
        u = uuid.uuid4()
        aglid = AddressGroupLogicalId(u)
        assert aglid.value == u

    def test_address_group_name(self) -> None:
        agn = AddressGroupName("RFC1918")
        assert agn.value == "RFC1918"

    def test_service_group_id(self) -> None:
        sgid = ServiceGroupId(7)
        assert sgid.value == 7
        assert ServiceGroupId.identity_type is ServiceGroupIdentity

    def test_service_group_logical_id(self) -> None:
        u = uuid.uuid4()
        sglid = ServiceGroupLogicalId(u)
        assert sglid.value == u

    def test_service_group_name(self) -> None:
        sgn = ServiceGroupName("Web Ports")
        assert sgn.value == "Web Ports"

    def test_license_id(self) -> None:
        lid = LicenseId(100)
        assert lid.value == 100
        assert LicenseId.identity_type is LicenseIdentity

    def test_license_sku(self) -> None:
        ls = LicenseSku("ENT-BWR-1G")
        assert ls.value == "ENT-BWR-1G"
        assert LicenseSku.identity_type is LicenseIdentity

    def test_license_name(self) -> None:
        ln = LicenseName("Enterprise 1G")
        assert ln.value == "Enterprise 1G"
        assert LicenseName.identity_type is LicenseIdentity

    def test_different_key_types_are_not_equal(self) -> None:
        """SegmentId(1) and EdgeId(1) are distinct dataclass instances."""
        sid = SegmentId(1)
        eid = EdgeId(1)
        assert sid != eid  # different types

    def test_same_key_type_equality(self) -> None:
        assert SegmentId(1) == SegmentId(1)
        assert SegmentId(1) != SegmentId(2)


class TestIdentityDataclasses:
    def test_segment_identity(self) -> None:
        u = uuid.uuid4()
        si = SegmentIdentity(
            name="Global Segment",
            segment_id=0,
            object_id=100,
            logical_id=u,
        )
        assert si.name == "Global Segment"
        assert si.segment_id == 0
        assert si.object_id == 100
        assert si.logical_id == u

    def test_edge_identity(self) -> None:
        u = uuid.uuid4()
        ei = EdgeIdentity(
            name="Branch-NYC",
            id=123,
            logical_id=u,
        )
        assert ei.name == "Branch-NYC"
        assert ei.id == 123
        assert ei.logical_id == u

    def test_application_identity(self) -> None:
        ai = ApplicationIdentity(name="Zoom", id=42)
        assert ai.name == "Zoom"
        assert ai.id == 42

    def test_profile_identity(self) -> None:
        pi = ProfileIdentity(name="Default Profile", id=10)
        assert pi.name == "Default Profile"
        assert pi.id == 10

    def test_address_group_identity(self) -> None:
        u = uuid.uuid4()
        agi = AddressGroupIdentity(
            name="RFC1918",
            id=5,
            logical_id=u,
        )
        assert agi.name == "RFC1918"
        assert agi.id == 5
        assert agi.logical_id == u

    def test_service_group_identity(self) -> None:
        u = uuid.uuid4()
        sgi = ServiceGroupIdentity(
            name="Web Ports",
            id=7,
            logical_id=u,
        )
        assert sgi.name == "Web Ports"
        assert sgi.id == 7
        assert sgi.logical_id == u

    def test_license_identity(self) -> None:
        li = LicenseIdentity(
            name="Enterprise 1G",
            id=100,
            license_id=200,
            sku="ENT-BWR-1G",
        )
        assert li.name == "Enterprise 1G"
        assert li.id == 100
        assert li.license_id == 200
        assert li.sku == "ENT-BWR-1G"

    def test_identity_is_frozen(self) -> None:
        si = SegmentIdentity(
            name="Global",
            segment_id=0,
            object_id=100,
            logical_id=uuid.uuid4(),
        )
        with pytest.raises(AttributeError):
            si.segment_id = 1  # pyright: ignore[reportAttributeAccessIssue]


def test_a_key_names_its_identity_type() -> None:
    assert SegmentId(2).identity_type is SegmentIdentity
    assert HubLogicalId.identity_type is HubIdentity
    assert isinstance(SegmentName("Guest"), IdentityKey)


def test_every_key_class_is_an_identity_key() -> None:
    keys = [
        obj
        for obj in vars(identity).values()
        if isinstance(obj, type)
        and issubclass(obj, IdentityKey)
        and obj is not IdentityKey
    ]
    assert len(keys) == 46  # every key class of the module today
    assert all(k.identity_type.__name__.endswith("Identity") for k in keys)


def test_a_key_without_an_identity_type_is_refused() -> None:
    with pytest.raises(TypeError, match=r"IdentityKey\[SomeIdentity\]"):

        @dataclass(frozen=True)
        class Bare(IdentityKey):  # pyright: ignore[reportMissingTypeArgument]
            value: int


@pytest.mark.parametrize(
    ("display_name", "name", "logical_id", "expected"),
    [
        ("Primary", "GE1", None, "Primary"),
        ("", "GE1", None, "GE1"),
        ("Disp", None, "lid-1", "Disp"),
        (None, None, "lid-1", "lid-1"),
        ("", "", "lid-1", "lid-1"),
        (None, None, None, None),
        ("", "", "", None),
    ],
)
def test_link_name_is_the_display_name_else_the_name_else_the_logical_id(
    display_name: str | None,
    name: str | None,
    logical_id: str | None,
    expected: str | None,
) -> None:
    assert identity.link_name(display_name, name, logical_id) == expected
