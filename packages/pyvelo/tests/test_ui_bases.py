import copy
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
    ui_module,
    ui_new_rule,
    ui_profile,
    ui_routed,
    ui_rule,
    ui_segment_entry,
    ui_wan_link,
)
from ui_shape import (
    Layer,
    Release,
    captured_keys,
    key_table,
    path_places,
    path_steps,
    shape_gaps,
)

RELEASE: Final[Release] = "7.0.1.1"
RELEASES: Final[tuple[Release, ...]] = ("6.4", RELEASE)
FAMILIES: Final[tuple[EdgeFamily, ...]] = ("edge6X0", "virtual", "edge7105g")
BASES: Final[list[tuple[Layer, str, dict[str, Any]]]] = [
    ("profile", "profile", ui_profile()),
    *(("edge", family, ui_edge(family)) for family in FAMILIES),
]
BASES_64: Final[list[tuple[Layer, str, dict[str, Any]]]] = [
    ("profile", "profile", ui_profile(release="6.4")),
    *(("edge", family, ui_edge(family, release="6.4")) for family in FAMILIES),
]
SINCE: Final[dict[str, Any]] = captured_keys()["since"][RELEASE]
SINCE_PATHS: Final = [
    (layer, module, path, leaf["always"])
    for layer, modules in SINCE.items()
    for module, paths in modules.items()
    for path, leaf in paths.items()
]
SINCE_PARAMS: Final = [
    pytest.param(layer, module, path, id=f"{layer}-{module}-{path}")
    for layer, module, path, _ in SINCE_PATHS
]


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


def _bases_of(layer: Layer, release: Release = RELEASE) -> list[dict[str, Any]]:
    bases = BASES if release == RELEASE else BASES_64
    return [base for base_layer, _, base in bases if base_layer == layer]


def _without_since_keys(base: dict[str, Any], layer: Layer) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for module, paths in SINCE.get(layer, {}).items():
        for path, leaf in paths.items():
            for _, node in path_places(result.get(module), path_steps(path), ""):
                for key in leaf["always"]:
                    node.pop(key, None)
    return result


@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("layer", ["profile", "edge"])
def test_bases_conform(layer: Layer, release: Release) -> None:
    for base in _bases_of(layer, release):
        for module, data in base.items():
            assert shape_gaps(layer, module, data, release=release) == []


@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize(
    ("layer", "module", "path"), sorted(key_table(RELEASE)), ids=str
)
def test_every_key_path_reaches_a_base(
    layer: Layer, module: str, path: str, release: Release
) -> None:
    steps = path.split(".") if path else []
    assert any(
        isinstance(node, Mapping)
        for base in _bases_of(layer, release)
        if module in base
        for node in _resolve(base[module], steps)
    )


@pytest.mark.parametrize("release", RELEASES)
def test_loaders_return_independent_copies(release: Release) -> None:
    first = ui_profile(release=release)
    first["deviceSettings"]["segments"].clear()
    assert ui_profile(release=release)["deviceSettings"]["segments"]
    edge = ui_edge(release=release)
    edge["deviceSettings"]["segments"].clear()
    assert ui_edge(release=release)["deviceSettings"]["segments"]
    entry = ui_segment_entry("QOS", descriptor(GLOBAL), release=release)
    entry["segment"]["name"] = "changed"
    changed = ui_segment_entry("QOS", descriptor(GLOBAL), release=release)
    assert changed["segment"]["name"] != "changed"


@pytest.mark.parametrize(
    ("layer", "base"), [pytest.param(lay, b, id=n) for lay, n, b in BASES_64]
)
def test_a_derived_base_lacks_the_since_keys(
    layer: Layer, base: dict[str, Any]
) -> None:
    for module, paths in SINCE.get(layer, {}).items():
        for path, leaf in paths.items():
            for _, node in path_places(base.get(module), path_steps(path), ""):
                assert not set(leaf["always"]) & set(node)


@pytest.mark.parametrize(
    ("layer", "name", "base"),
    [(*b,) for b in BASES],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_a_derived_base_differs_only_by_the_since_keys(
    layer: Layer, name: str, base: dict[str, Any]
) -> None:
    derived = next(b for _, n, b in BASES_64 if n == name)
    assert _without_since_keys(base, layer) == derived


def test_deriving_leaves_the_captured_base_whole() -> None:
    ui_profile(release="6.4")
    nat = ui_profile()["deviceSettings"]["segments"][0]["nat"]
    assert "lanSideNat" in nat


@pytest.mark.parametrize(("layer", "module", "path"), SINCE_PARAMS)
def test_every_since_path_reaches_a_base(layer: Layer, module: str, path: str) -> None:
    steps = path_steps(path)
    assert any(
        isinstance(node, Mapping)
        for base in _bases_of(layer)
        if module in base
        for node in _resolve(base[module], steps)
    )


def test_profile_segments_follow_the_given_descriptors() -> None:
    given = [descriptor(GLOBAL), descriptor(VOICE)]
    profile = ui_profile(given)
    for module in ("deviceSettings", "QOS", "firewall"):
        assert [e["segment"] for e in profile[module]["segments"]] == given


def test_ui_module_replaces_only_segments() -> None:
    marker = {"segment": descriptor(GLOBAL), "outbound": []}
    built = ui_module("firewall", [marker])
    base = ui_profile()["firewall"]
    assert built["segments"] == [marker]
    assert {k: v for k, v in built.items() if k != "segments"} == {
        k: v for k, v in base.items() if k != "segments"
    }


def test_ui_module_keeps_only_the_model_of_the_family() -> None:
    base = ui_profile()["deviceSettings"]["models"]
    for family in FAMILIES:
        built = ui_module("deviceSettings", family=family)
        assert built["models"] == {family: base[family]}


def test_ui_module_keeps_the_named_models_in_base_order() -> None:
    base = ui_profile()["deviceSettings"]["models"]
    built = ui_module("deviceSettings", models=["edge840", "edge510"])
    assert list(built["models"]) == [k for k in base if k in {"edge840", "edge510"}]
    assert built["models"] == {k: base[k] for k in built["models"]}


def test_ui_rule_takes_the_callers_name() -> None:
    assert ui_rule("firewall", "outbound", "r1")["name"] == "r1"


def test_ui_module_and_rule_return_independent_copies() -> None:
    module = ui_module("QOS")
    module["segments"].clear()
    assert ui_module("QOS")["segments"]
    rule = ui_rule("QOS", "rules", "r1")
    rule["match"]["changed"] = True
    assert "changed" not in ui_rule("QOS", "rules", "r1")["match"]


def test_ui_new_rule_has_no_logical_id() -> None:
    rule = ui_new_rule("QOS", "rules", "r1", layer="edge")
    assert "ruleLogicalId" not in rule
    assert rule["name"] == "r1"
    assert "ruleLogicalId" in ui_rule("QOS", "rules", "r1", layer="edge")


def test_ui_wan_link_returns_an_independent_copy() -> None:
    link = ui_wan_link()
    link["classesOfService"]["classesOfService"].clear()
    assert ui_wan_link()["classesOfService"]["classesOfService"]
    assert ui_wan_link() == ui_edge()["WAN"]["links"][0]


def test_ui_routed_returns_an_independent_copy() -> None:
    row = ui_routed("GE3")
    row["l2"]["MTU"] = 9000
    assert ui_routed("GE3")["l2"]["MTU"] != 9000
    assert ui_routed("GE3")["name"] == "GE3"


def test_ui_routed_refuses_an_unknown_name() -> None:
    with pytest.raises(KeyError, match="GE1"):
        ui_routed("GE1")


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
