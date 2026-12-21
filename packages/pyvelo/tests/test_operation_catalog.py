from dataclasses import replace

import pytest
from pyvelo.client.catalog import catalog
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.core.versions import VcoVersionError


def test_shared_endpoints_agree_on_effect_and_availability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read = EnterpriseGroup.get_enterprise_edges
    for conflicting, error in (
        (
            replace(read, attributes=replace(read.attributes, effect="delete")),
            ValueError,
        ),
        (
            replace(
                read,
                availability=MonitoringGroup.get_link_degradation_details.availability,
            ),
            VcoVersionError,
        ),
    ):
        monkeypatch.setattr(EnterpriseGroup, "get_enterprise_edges", conflicting)
        with pytest.raises(error):
            _ = catalog.__wrapped__()


def test_all_group_members_are_classified() -> None:
    entries = catalog()
    assert len(entries) > 100
    for name, entry in entries.items():
        assert entry.name == name
        if entry.method is not None:
            assert entry.availability is not None
            assert entry.method.count("/") == 1
            assert entry.method.split("/")[0].isalpha()
            assert entry.method.split("/")[1][0].islower()


def test_helpers_send_no_method_of_their_own() -> None:
    entries = catalog()
    for name in ("configuration.write_module", "event.stream_events"):
        assert entries[name].method is None
        assert entries[name].transport is None
    assert entries["configuration.write_module"].attributes.effect == "update"
    assert entries["execute_vco_api"].attributes.effect == "dynamic"
    assert entries["edge.delete_edge"].attributes.effect == "delete"
