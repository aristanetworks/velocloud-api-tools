from typing import Final, NamedTuple

from pyvelo.manage.model.profile import Routed
from row_values import Changes, Path


class SettingCase(NamedTuple):
    setting: str
    value: bool | str
    wire: Changes


FLAGS: Final[dict[str, Path]] = {
    "advertise": ("advertise",),
    "nat_direct": ("natDirect",),
    "edge_to_edge_encryption": ("edgeToEdgeEncryption",),
    "underlay_accounting": ("underlayAccounting",),
    "ping_response": ("pingResponse",),
    "dns_proxy": ("dnsProxy",),
    "lldp": ("l2", "lldp", "enabled"),
}


def source_check(rpf: str, *, trusted: bool) -> Changes:
    return {("trusted",): trusted, ("rpf",): rpf}


ROLE_KEYS: Final = ("natDirect", "edgeToEdgeEncryption", "underlayAccounting")
SETTING_CASES: Final = (
    *(
        SettingCase(flag, value, {path: value})
        for flag, path in FLAGS.items()
        for value in (True, False)
    ),
    SettingCase("rpf", "specific", source_check("SPECIFIC", trusted=False)),
    SettingCase("rpf", "loose", source_check("LOOSE", trusted=True)),
    SettingCase("rpf", "disabled", source_check("DISABLED", trusted=True)),
    SettingCase("description", "to the core", {("description",): "to the core"}),
)
SETTING_IDS: Final = [f"{case.setting}-{case.value}" for case in SETTING_CASES]


def stating[P: Routed](port: P, **settings: bool | str) -> P:
    return type(port).model_validate({**dict(port), **settings})


def with_case[P: Routed](port: P, case: SettingCase) -> P:
    return stating(port, **{case.setting: case.value})
