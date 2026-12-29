from collections.abc import Callable
from typing import Any, Final

from lab_stages import edited, profile_at
from put_context import desired_at
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.interfaces_get import INTERFACES
from pyvelo.manage.bindings.interfaces_put import put_models
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.profile import Routed
from pyvelo.wire.families import SUPPORTED_FAMILIES

CREATED: Final = "02-hub-profile-created"


def _routed_rows(modules: Any) -> list[Any]:
    blocks = modules["deviceSettings"]["data"]["models"].values()
    return [row for block in blocks for row in block["routedInterfaces"]]


def _ping_response_absent(modules: Any) -> None:
    for row in _routed_rows(modules):
        del row["pingResponse"]


def _virtual_ge3(*, ping_response: bool | None) -> Callable[[Any], None]:
    def change(modules: Any) -> None:
        block = modules["deviceSettings"]["data"]["models"]["virtual"]
        port = next(r for r in block["routedInterfaces"] if r["name"] == "GE3")
        port["pingResponse"] = ping_response

    return change


def test_a_new_profile_reads_every_family_it_carries_but_edge1000() -> None:
    wire, names = profile_at(CREATED, "ut1-hub")
    data: Any = wire.modules["deviceSettings"]["data"]
    carried = data["models"]
    found = INTERFACES.get(wire, names)
    assert not isinstance(found, Unrepresentable)
    assert set(found) == set(carried) - {"edge1000"}
    assert set(found) <= SUPPORTED_FAMILIES
    assert len(found) == 12
    for family, settings in found.items():
        assert list(settings.interfaces) == list(lan_ports(family))


def test_routed_ports_without_ping_response_read_as_answering_pings() -> None:
    wire, names = profile_at(CREATED, "ut1-hub")
    older = edited(wire, _ping_response_absent)
    assert INTERFACES.get(older, names) == INTERFACES.get(wire, names)


def test_writing_the_ports_leaves_an_absent_ping_response_absent() -> None:
    wire, names = profile_at(CREATED, "ut1-hub")
    older = edited(wire, _ping_response_absent)
    value = INTERFACES.get(older, names)
    assert not isinstance(value, Unrepresentable)
    written = put_models(older, value, desired_at(CREATED))
    assert all("pingResponse" not in row for row in _routed_rows(written.modules))
    assert INTERFACES.get(written, names) == value


def test_a_null_ping_response_reads_as_answering_pings() -> None:
    wire, names = profile_at(CREATED, "ut1-hub")
    nulled = edited(wire, _virtual_ge3(ping_response=None))
    assert INTERFACES.get(nulled, names) == INTERFACES.get(wire, names)


def test_a_routed_port_not_answering_pings_reads_as_silent() -> None:
    wire, names = profile_at(CREATED, "ut1-hub")
    silent = edited(wire, _virtual_ge3(ping_response=False))
    found = INTERFACES.get(silent, names)
    assert not isinstance(found, Unrepresentable)
    port = found["virtual"].interfaces["GE3"]
    assert isinstance(port, Routed)
    assert port.ping_response is False
