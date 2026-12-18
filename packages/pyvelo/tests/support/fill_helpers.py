from pyvelo.core.json import Json
from pyvelo.wire.fills import Fill, fill_for


def fill() -> Fill:
    found = fill_for("7.0.1.2")
    assert found is not None
    return found


def vlan_row(vlan_id: int, **held: Json) -> dict[str, Json]:
    row: dict[str, Json] = {"vlanId": vlan_id, "dhcp": {"enabled": True}}
    return row | held


def routed_row(
    name: str, overlay: str = "AUTO_DISCOVERED", **held: Json
) -> dict[str, Json]:
    row: dict[str, Json] = {
        "name": name,
        "wanOverlay": overlay,
        "l2": {"MTU": 1500},
        "ospf": {"enabled": False},
        "v6Detail": {
            "addressing": {"type": "DHCP_STATELESS"},
            "ospf": {"enabled": False},
            "clientPrefixDelegation": None,
        },
    }
    return row | held


def edge_settings(
    networks: list[Json], routed: list[Json] | None = None
) -> dict[str, Json]:
    return {"lan": {"networks": networks}, "routedInterfaces": routed or []}


def profile_settings(
    networks: list[Json], models: dict[str, Json] | None = None
) -> dict[str, Json]:
    return {"lan": {"networks": networks}, "models": models or {}}
