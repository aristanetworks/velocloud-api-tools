from typing import Final, Literal

from pyvelo.core.json import Json

AG: Final = "a1b2c3d4-0000-4000-8000-00000000a001"
SG: Final = "a1b2c3d4-0000-4000-8000-00000000b001"
CORP: Final[dict[str, Json]] = {"address_group": "corp-users"}
WEB: Final[dict[str, Json]] = {"service_group": "web"}
HIGH_PORTS: Final[dict[str, Json]] = {"low": 1024, "high": 2048}
SOURCE_24: Final = {"sip": "10.62.1.0", "ssm": "255.255.255.0"}
BOTH: Final = "a side matches by groups or by address and ports, not both"


def ports(side: Literal["s", "d"], low: int, high: int) -> dict[str, Json]:
    return {f"{side}port_low": low, f"{side}port_high": high}
