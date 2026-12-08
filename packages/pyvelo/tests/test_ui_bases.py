import ipaddress
import re
from collections.abc import Iterator, Mapping
from typing import Any, Final

import pytest
from pyvelo.client.schemas.configuration import EnterpriseConfigurationProfile
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.findings import refusals
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.schema import MODULE_ROOTS
from pyvelo.testing import make_module_json
from segment_helpers import GLOBAL, VOICE, descriptor
from ui_bases import (
    EdgeFamily,
    ui_edge,
    ui_profile,
    ui_segment_entry,
)
from ui_shape import Layer, key_table, shape_gaps

RELEASE: Final = "7.0.1.1"
FAMILIES: Final[tuple[EdgeFamily, ...]] = ("edge6X0", "virtual", "edge7105g")
BASES: Final[list[tuple[Layer, str, dict[str, Any]]]] = [
    ("profile", "profile", ui_profile()),
    *(("edge", family, ui_edge(family)) for family in FAMILIES),
]
BASE_PARAMS: Final = [pytest.param(layer, base, id=name) for layer, name, base in BASES]
KEPT_V4: Final = {
    "0.0.0.0",
    "127.0.0.1",
    "255.255.255.0",
    "255.255.255.255",
}
SEGMENT_CONSTANTS: Final = {
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
    "44444444-4444-4444-8444-444444444444",
}
V4: Final = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
V6: Final = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
UUID: Final = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
FAKE_UUID: Final = re.compile(r"^([0-9a-f]{8})-0000-4000-8000-([0-9a-f]{12})$")
DOMAIN: Final = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
RFC5737: Final = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
DOC_V6: Final = ipaddress.ip_network("2001:db8::/32")
LINK_LOCAL: Final = ipaddress.ip_network("fe80::/10")


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _resolve(data: Any, steps: list[str]) -> Iterator[Any]:
    if not steps:
        yield data
        return
    if not isinstance(data, Mapping):
        return
    step, rest = steps[0], steps[1:]
    if step.endswith("[]"):
        items = data.get(step.removesuffix("[]"))
        if isinstance(items, list):
            for item in items:
                yield from _resolve(item, rest)
    elif step in data:
        yield from _resolve(data[step], rest)


def _bases_of(layer: Layer) -> list[dict[str, Any]]:
    return [base for base_layer, _, base in BASES if base_layer == layer]


@pytest.mark.parametrize(("layer", "base"), BASE_PARAMS)
def test_bases_conform(layer: Layer, base: dict[str, Any]) -> None:
    for module, data in base.items():
        assert shape_gaps(layer, module, data, release=RELEASE) == []


@pytest.mark.parametrize(
    ("layer", "module", "path"), sorted(key_table(RELEASE)), ids=str
)
def test_every_key_path_reaches_a_base(layer: Layer, module: str, path: str) -> None:
    steps = path.split(".") if path else []
    assert any(
        isinstance(node, Mapping)
        for base in _bases_of(layer)
        if module in base
        for node in _resolve(base[module], steps)
    )


@pytest.mark.parametrize(
    "base", [p.values[1] for p in BASE_PARAMS], ids=[p.id for p in BASE_PARAMS]
)
def test_bases_hold_no_lab_data(base: dict[str, Any]) -> None:
    for text in _strings(base):
        assert "{ENCRYPTED}" not in text
        assert "@" not in text
        for found in V4.findall(text):
            address = ipaddress.ip_address(found)
            assert found in KEPT_V4 or any(address in net for net in RFC5737), found
        for found in V6.findall(text):
            address = ipaddress.ip_address(found)
            assert found == "::" or address in DOC_V6 or address in LINK_LOCAL, found
        for found in UUID.findall(text):
            assert FAKE_UUID.match(found) or found in SEGMENT_CONSTANTS, found
        if not UUID.fullmatch(text):
            for found in DOMAIN.findall(V4.sub("", text)):
                assert found.endswith((".test", "example.com")), found


def test_loaders_return_independent_copies() -> None:
    first = ui_profile()
    first["deviceSettings"]["segments"].clear()
    assert ui_profile()["deviceSettings"]["segments"]
    edge = ui_edge()
    edge["deviceSettings"]["segments"].clear()
    assert ui_edge()["deviceSettings"]["segments"]
    entry = ui_segment_entry("QOS", descriptor(GLOBAL))
    entry["segment"]["name"] = "changed"
    assert ui_segment_entry("QOS", descriptor(GLOBAL))["segment"]["name"] != "changed"


def test_profile_segments_follow_the_given_descriptors() -> None:
    given = [descriptor(GLOBAL), descriptor(VOICE)]
    profile = ui_profile(given)
    for module in ("deviceSettings", "QOS", "firewall"):
        assert [e["segment"] for e in profile[module]["segments"]] == given


def test_unknown_release_is_refused() -> None:
    with pytest.raises(ValueError, match=r"no UI base for release 6\.4"):
        ui_profile(release="6.4")


@pytest.mark.parametrize(
    ("layer", "module", "data"),
    [
        pytest.param(
            layer,
            module,
            data,
            id=f"{name}-{module}",
        )
        for layer, name, base in BASES
        for module, data in base.items()
        if module in MODULE_ROOTS
    ],
)
def test_engine_reads_bases_without_repairs(
    layer: Layer, module: str, data: dict[str, Any]
) -> None:
    plan = plan_row(module, data, {}, Context(Scope(layer, module)))
    assert plan.changed is False
    assert plan.repairs == ()
    assert refusals(plan.findings) == ()


def test_profile_base_validates_as_a_configuration() -> None:
    rows = [
        make_module_json(name, data, module_id=index)
        for index, (name, data) in enumerate(ui_profile().items(), start=1)
    ]
    EnterpriseConfigurationProfile.model_validate(
        {"name": "P", "id": 100, "modules": rows}
    )
