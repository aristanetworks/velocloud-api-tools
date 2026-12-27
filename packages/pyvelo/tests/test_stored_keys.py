"""Fields of enterprise rows are read under the key the VCO stores them at."""

from pyvelo.client.models.enterprise.service_data import LoadSharingMethod
from pyvelo.client.schemas.edge import EdgeLink

from ._type_support import require_present


def test_an_edge_link_s_backup_state_is_read() -> None:
    link = EdgeLink.model_validate({"id": 7, "backupState": "UNCONFIGURED"})
    assert link.back_up_state == "UNCONFIGURED"
    assert link.model_dump(mode="json", by_alias=True, exclude_unset=True) == {
        "id": 7,
        "backupState": "UNCONFIGURED",
    }


def test_a_data_center_s_load_sharing_hash_is_read_whole() -> None:
    stored = {
        "algo": "HASH_BASED",
        "hashParams": {
            "srcIp": True,
            "destIp": True,
            "srcPort": False,
            "destPort": False,
            "protocol": False,
        },
    }
    method = LoadSharingMethod.model_validate(stored)
    params = require_present(method.hash_params)
    assert (params.source_ip, params.source_port) == (True, False)
    assert method.model_dump(mode="json", by_alias=True) == stored
