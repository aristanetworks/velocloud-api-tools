from typing import Final, NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.model.profile import Routed
from row_values import Path


class SettingCase(NamedTuple):
    setting: str
    value: bool | str
    path: Path
    wire: Json


FLAGS: Final[dict[str, Path]] = {
    "advertise": ("advertise",),
    "nat_direct": ("natDirect",),
    "edge_to_edge_encryption": ("edgeToEdgeEncryption",),
    "underlay_accounting": ("underlayAccounting",),
    "ping_response": ("pingResponse",),
    "dns_proxy": ("dnsProxy",),
    "trusted": ("trusted",),
    "lldp": ("l2", "lldp", "enabled"),
}
ROLE_KEYS: Final = ("natDirect", "edgeToEdgeEncryption", "underlayAccounting")
SETTING_CASES: Final = (
    *(
        SettingCase(flag, value, path, value)
        for flag, path in FLAGS.items()
        for value in (True, False)
    ),
    SettingCase("reverse_path_forwarding", "specific", ("rpf",), "SPECIFIC"),
    SettingCase("reverse_path_forwarding", "loose", ("rpf",), "LOOSE"),
    SettingCase("reverse_path_forwarding", "disabled", ("rpf",), "DISABLED"),
    SettingCase("description", "to the core", ("description",), "to the core"),
)
SETTING_IDS: Final = [f"{case.setting}-{case.value}" for case in SETTING_CASES]


def stating[P: Routed](port: P, **settings: bool | str) -> P:
    return type(port).model_validate({**dict(port), **settings})


def with_case[P: Routed](port: P, case: SettingCase) -> P:
    trusted = {"trusted": True} if case.setting == "reverse_path_forwarding" else {}
    return stating(port, **trusted, **{case.setting: case.value})
