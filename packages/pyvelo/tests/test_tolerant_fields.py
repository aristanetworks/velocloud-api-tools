from typing import Annotated

import pytest
from pydantic import MISSING
from pyvelo.client.models.configuration.device_settings.lan import (
    LanNetwork,
    LanWiredInterface,
    LanWirelessInterface,
)
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceBase,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    SegmentBgp,
    SegmentDns,
    SegmentEcmp,
)
from pyvelo.core import VcoModel
from pyvelo.core.fields import Lenient, NoneIsFalse

from .list_models import Root


def test_defaulting_markers_still_default_on_parse() -> None:
    assert Root.model_validate({"safe": "abc"}).safe is False


class Net(VcoModel):
    name: str
    advertise: Annotated[bool, NoneIsFalse] = True
    lease: Annotated[int, Lenient(lambda v: 86400 if v is None else v)] = 86400
    passive: Annotated[bool, Lenient(lambda v: True if v in (None, "") else v)] = True
    note: str | None = "n"
    opt: int | MISSING = 5
    both: int | None | MISSING = MISSING


def test_tolerant_fields_still_tolerate_on_parse() -> None:
    net = Net.model_validate(
        {"name": "n", "advertise": None, "lease": None, "passive": ""}
    )
    assert (net.advertise, net.lease, net.passive) == (False, 86400, True)


@pytest.mark.parametrize(
    ("model", "stored"),
    [
        (LanWiredInterface, {"name": "GE1"}),
        (LanWirelessInterface, {"name": "WLAN1", "ssid": "s", "passphrase": "p"}),
        (LanNetwork, {"name": "Corporate", "vlanId": 1}),
        (RoutedInterfaceBase, {"name": "GE3"}),
        (SegmentBgp, {}),
        (
            SegmentDns,
            {"primaryProvider": {}, "backupProvider": {}, "privateProviders": {}},
        ),
        (SegmentEcmp, {"loadSharing": {"hashParams": {}}}),
    ],
)
def test_a_null_override_flag_reads_as_false(
    model: type[VcoModel], stored: dict[str, object]
) -> None:
    read = model.model_validate({**stored, "override": None})
    assert vars(read)["override"] is False
