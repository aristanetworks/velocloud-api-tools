import ast
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Final

import pytest
import pyvelo
import pyvelo.engine
from pyvelo.engine.annotations import OWNERS, Check
from pyvelo.engine.schema import ROOTS, schema_of

from .schema_support import reachable_classes

ENGINE = "pyvelo.engine"
ANNOTATIONS = f"{ENGINE}.annotations"
SCHEMA = f"{ENGINE}.schema"
TEXT = f"{ENGINE}.text"
JSON = f"{ENGINE}.json"
ORDER = f"{ENGINE}.order"
OWNER_OF = {cls.__name__: owner for cls, owner in OWNERS.items()}
# The typed wire serializer is the sole consumer of the shared placement lookup.
OWNER_OF["declared_layer_kind"] = "pyvelo.core.base"


def _sources(package: str, root: Path) -> dict[str, str]:
    sources: dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        sources[".".join((package, *parts))] = path.read_text()
    return sources


def engine_sources() -> dict[str, str]:
    return _sources(ENGINE, Path(pyvelo.engine.__path__[0]))


def src_sources() -> dict[str, str]:
    return _sources("pyvelo", Path(pyvelo.__path__[0]))


def _annotation_names(tree: ast.Module) -> tuple[dict[str, str], set[str]]:
    names: dict[str, str] = {}
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == ANNOTATIONS:
            names.update(
                (alias.asname or alias.name, alias.name)
                for alias in node.names
                if alias.name in OWNER_OF
            )
        elif isinstance(node, ast.ImportFrom) and node.module == ENGINE:
            modules.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name == "annotations"
            )
        elif isinstance(node, ast.Import):
            modules.update(
                alias.asname
                for alias in node.names
                if alias.name == ANNOTATIONS and alias.asname
            )
    return names, modules


def _marker(node: ast.expr, names: dict[str, str], modules: set[str]) -> list[str]:
    match node:
        case ast.Name(id=name) if name in names:
            return [names[name]]
        case ast.Attribute(value=ast.Name(id=module), attr=attr) if (
            module in modules and attr in OWNER_OF
        ):
            return [attr]
        case ast.Tuple(elts=items):
            return [m for item in items for m in _marker(item, names, modules)]
        case ast.BinOp(left=left, right=right):
            return [*_marker(left, names, modules), *_marker(right, names, modules)]
        case _:
            return []


def _reads(node: ast.AST, names: dict[str, str], modules: set[str]) -> list[str]:
    match node:
        case ast.Call(func=ast.Name(id="isinstance" | "issubclass"), args=[_, kinds]):
            return _marker(kinds, names, modules)
        case ast.Call(func=ast.Attribute(attr="annotation"), args=[kind]):
            return _marker(kind, names, modules)
        case ast.MatchClass(cls=kind):
            return _marker(kind, names, modules)
        case ast.Call(func=callee):
            return [
                m for m in _marker(callee, names, modules) if m == "declared_layer_kind"
            ]
        case _:
            return []


def source_read_violations(sources: Mapping[str, str]) -> list[str]:
    found: list[str] = []
    for module, source in sources.items():
        if module in {ANNOTATIONS, SCHEMA}:
            continue
        tree = ast.parse(source)
        names, modules = _annotation_names(tree)
        for node in ast.walk(tree):
            for name in _reads(node, names, modules):
                if OWNER_OF[name] != module:
                    line = getattr(node, "lineno", 0)
                    found.append(
                        f"{module}:{line}: A1: {name} is read outside {OWNER_OF[name]}"
                    )
    return found


def _within(name: str, root: str) -> bool:
    return name == root or name.startswith(f"{root}.")


def _forbidden(name: str) -> bool:
    return (
        _within(name, "pyvelo.config")
        or _within(name, "pyvelo.client.derived_refs")
        or _within(name, "pyvelo.client.hub_services")
        or name.startswith("pyvelo.client.module_")
    )


def _base(node: ast.ImportFrom, module: str, *, is_package: bool) -> str:
    if node.level == 0:
        return node.module or ""
    package = module if is_package else module.rpartition(".")[0]
    parts = package.split(".")
    parts = parts[: len(parts) - (node.level - 1)]
    return ".".join([*parts, *([node.module] if node.module else [])])


def _imported(node: ast.stmt, module: str, *, is_package: bool) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        base = _base(node, module, is_package=is_package)
        return [base, *(f"{base}.{alias.name}" for alias in node.names)]
    return []


def _annotation_reads(
    node: ast.stmt, module: str, *, is_package: bool
) -> Iterator[str | None]:
    if isinstance(node, ast.Import):
        if any(alias.name == ANNOTATIONS for alias in node.names):
            yield None
    elif isinstance(node, ast.ImportFrom):
        base = _base(node, module, is_package=is_package)
        for alias in node.names:
            if base == ANNOTATIONS:
                yield None if alias.name == "*" else alias.name
            elif base == ENGINE and alias.name == "annotations":
                yield None


def _module_violations(module: str, source: str, *, is_package: bool) -> list[str]:
    found: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Import | ast.ImportFrom):
            continue
        where = f"{module}:{node.lineno}"
        imported = _imported(node, module, is_package=is_package)
        if any(_forbidden(name) for name in imported):
            found.append(
                (
                    node.lineno,
                    f"{where}: rule 0: {module} imports the old engine",
                )
            )
        if module != SCHEMA and any(
            _within(name, root)
            for name in imported
            for root in ("pyvelo.core", "pydantic", "pydantic_core")
            if not _within(name, "pyvelo.core.json")
        ):
            found.append(
                (
                    node.lineno,
                    f"{where}: rule 1: only {SCHEMA} imports pyvelo.core or pydantic",
                )
            )
        if module in {TEXT, JSON, ORDER} and any(
            _within(name, "pyvelo") for name in imported
        ):
            found.append(
                (
                    node.lineno,
                    f"{where}: rule 2: {module} imports nothing from pyvelo",
                )
            )
        if module in {ANNOTATIONS, SCHEMA}:
            continue
        for name in _annotation_reads(node, module, is_package=is_package):
            if name is None:
                found.append(
                    (
                        node.lineno,
                        f"{where}: rule 3: the annotations module is imported whole",
                    )
                )
            elif OWNER_OF.get(name, module) != module:
                found.append(
                    (
                        node.lineno,
                        f"{where}: rule 3: {name} is read outside {OWNER_OF[name]}",
                    )
                )
    return [text for _, text in sorted(found)]


def owner_violations(sources: Mapping[str, str]) -> list[str]:
    found: list[str] = []
    for module, source in sources.items():
        is_package = module == ENGINE or any(
            other.startswith(f"{module}.") for other in sources
        )
        found.extend(_module_violations(module, source, is_package=is_package))
    return found


def test_the_engine_reads_markers_only_where_it_should() -> None:
    sources = engine_sources()
    assert {
        ANNOTATIONS,
        SCHEMA,
        TEXT,
        f"{ENGINE}.paths",
        f"{ENGINE}.derive",
        f"{ENGINE}.roles",
        f"{ENGINE}.segments",
        f"{ENGINE}.validate",
        f"{ENGINE}.checks",
        f"{ENGINE}.requires",
        f"{ENGINE}.schedule",
        f"{ENGINE}.configuration",
        ORDER,
        f"{ENGINE}.jobs",
        f"{ENGINE}.emit",
        f"{ENGINE}.views",
        f"{ENGINE}.draft",
        f"{ENGINE}.check",
    } <= set(sources)
    assert {
        OWNER_OF["HubRole"],
        OWNER_OF["SharedAcross"],
        OWNER_OF["InheritedItems"],
    } == {
        f"{ENGINE}.roles",
        f"{ENGINE}.segments",
    }
    assert {
        OWNER_OF[name]
        for name in (
            "FixedList",
            "RefersTo",
            "Provides",
            "Check",
            "MostItems",
            "UsedOnlyWhen",
            "OnlyOnGlobalSegment",
            "Related",
            "Unique",
        )
    } == {f"{ENGINE}.validate"}
    assert OWNER_OF["Requires"] == f"{ENGINE}.requires"
    assert owner_violations(sources) == []


def test_no_marker_is_read_outside_its_owner_anywhere_in_src() -> None:
    sources = src_sources()
    assert "pyvelo.client.models.configuration.firewall.root" in sources
    assert "pyvelo.core.owned" in sources
    assert source_read_violations(sources) == []


@pytest.mark.parametrize(
    "source",
    [
        "from pyvelo.engine.annotations import declared_layer_kind as kind\nkind(x)\n",
        "from pyvelo.engine import annotations as a\na.declared_layer_kind(x)\n",
        "from pyvelo.engine.annotations import Layering\nisinstance(x, Layering)\n",
        "from pyvelo.engine.annotations import Member as M\nissubclass(x, (int, M))\n",
        "from pyvelo.engine import annotations as a\nf.annotation(a.Layering)\n",
        (
            "from pyvelo.engine.annotations import Flag, Layering\n"
            "match x:\n    case Layering():\n        pass\n"
        ),
        (
            "from pyvelo.engine.annotations import Layering, Secret\n"
            "isinstance(x, Secret | Layering)\n"
        ),
    ],
)
def test_a_marker_read_outside_its_owner_in_src_is_found(source: str) -> None:
    found = source_read_violations({"pyvelo.client.models.x": source})
    assert found
    assert all("A1" in line and "pyvelo.client.models.x:" in line for line in found)


def test_a_marker_may_be_read_by_its_owner_in_src() -> None:
    source = "from pyvelo.engine.annotations import Layering\nisinstance(x, Layering)\n"
    assert source_read_violations({OWNER_OF["Layering"]: source}) == []


def test_a_model_may_declare_a_marker() -> None:
    source = (
        "from pyvelo.engine.annotations import Layering, Member\n"
        "from pyvelo.engine import annotations as rules\n"
        "x: Annotated[int, Layering('edge_only'), rules.Member('g')] = 0\n"
    )
    assert source_read_violations({"pyvelo.client.models.x": source}) == []


def test_a_violation_is_found() -> None:
    sources = {
        "pyvelo.engine.paths": "from pyvelo.core.fields import get_key_spec\n",
        "pyvelo.engine.diff": "from pyvelo.engine.annotations import Secret\n",
    }
    found = owner_violations(sources)
    assert len(found) == 2
    assert "pyvelo.engine.paths:1" in found[0]
    assert "Secret" in found[1]


@pytest.mark.parametrize(
    "source",
    [
        "import pydantic\n",
        "from pydantic import BaseModel\n",
        "from pydantic_core import PydanticUndefined\n",
        "from pydantic.fields import FieldInfo\n",
        "import pyvelo.core\n",
        "from pyvelo import core\n",
        "from pyvelo.core import fields\n",
        "from ..core import fields\n",
    ],
)
def test_only_schema_imports_pydantic_or_core(source: str) -> None:
    assert len(owner_violations({"pyvelo.engine.paths": source})) == 1
    assert owner_violations({SCHEMA: source}) == []


@pytest.mark.parametrize(
    "source",
    [
        "import pyvelo.config\n",
        "from pyvelo.config import plan\n",
        "from pyvelo import config\n",
        "from pyvelo.client import module_store\n",
        "from pyvelo.client.module_store import ModuleStore\n",
        "from pyvelo.client.derived_refs import refs\n",
        "from pyvelo.client import hub_services\n",
        "from ..config import plan\n",
    ],
)
def test_the_engine_does_not_import_the_old_configuration_engine(source: str) -> None:
    for module in (SCHEMA, "pyvelo.engine.paths"):
        found = owner_violations({module: source})
        assert len(found) == 1
        assert "rule 0" in found[0]


def test_the_engine_may_import_the_client_models() -> None:
    source = "from pyvelo.client.models import enterprise\n"
    assert owner_violations({SCHEMA: source}) == []


@pytest.mark.parametrize(
    "source",
    [
        "from . import schema\n",
        "from .schema import Schema\n",
        "from pyvelo.client import models\n",
        "import pyvelo\n",
    ],
)
def test_text_imports_nothing_of_pyvelo(source: str) -> None:
    found = owner_violations({TEXT: source})
    assert len(found) == 1
    assert f"{TEXT}:1" in found[0]
    assert "rule 2" in found[0]


@pytest.mark.parametrize(
    "source",
    ["from . import schema\n", "from pyvelo.core import base\n", "import pyvelo\n"],
)
def test_json_imports_nothing_of_pyvelo(source: str) -> None:
    found = owner_violations({JSON: source})
    assert found
    assert all("rule" in line and f"{JSON}:1" in line for line in found)
    assert any("rule 2" in line for line in found)


@pytest.mark.parametrize(
    "source",
    ["from . import schema\n", "from pyvelo.core import base\n", "import pyvelo\n"],
)
def test_order_imports_nothing_of_pyvelo(source: str) -> None:
    found = owner_violations({ORDER: source})
    assert found
    assert all("rule" in line and f"{ORDER}:1" in line for line in found)
    assert any("rule 2" in line for line in found)


def test_text_may_import_the_standard_library() -> None:
    assert (
        owner_violations({TEXT: "import json\nfrom dataclasses import dataclass\n"})
        == []
    )


def test_a_relative_import_of_a_marker_is_found() -> None:
    sources = {"pyvelo.engine.diff": "from .annotations import Secret\n"}
    found = owner_violations(sources)
    assert len(found) == 1
    assert "Secret" in found[0]


def test_a_marker_may_be_read_by_its_owner() -> None:
    owner = OWNER_OF["Default"]
    sources = {owner: "from .annotations import Default\n"}
    assert owner_violations(sources) == []
    assert len(owner_violations({"pyvelo.engine.diff": sources[owner]})) == 1


def test_the_package_init_resolves_relative_imports_against_itself() -> None:
    sources = {
        ENGINE: "from .annotations import Secret\n",
        f"{ENGINE}.diff": "x = 1\n",
    }
    found = owner_violations(sources)
    assert len(found) == 1
    assert found[0].startswith(f"{ENGINE}:1")


@pytest.mark.parametrize(
    "source",
    [
        "import pyvelo.engine.annotations\n",
        "from pyvelo.engine import annotations\n",
        "from . import annotations\n",
        "from .annotations import *\n",
        "from pyvelo.engine.annotations import *\n",
    ],
)
def test_the_annotations_module_is_not_imported_whole(source: str) -> None:
    found = owner_violations({"pyvelo.engine.diff": source})
    assert len(found) == 1
    assert "imported whole" in found[0]
    assert owner_violations({SCHEMA: source}) == []


def test_violations_come_in_sources_order_then_line() -> None:
    sources = {
        "pyvelo.engine.b": (
            "import os\nimport pydantic\nfrom .annotations import Secret\n"
        ),
        "pyvelo.engine.a": "import pydantic\n",
    }
    found = owner_violations(sources)
    assert [line.split(": ")[0] for line in found] == [
        "pyvelo.engine.b:2",
        "pyvelo.engine.b:3",
        "pyvelo.engine.a:1",
    ]


CHECKS_NO_DECLARATION_FITS: Final = {
    "hub_list_needs_flag": "a flag and three hub lists of one segment's VPN",
    "hub_repeated": "a hub repeated within any of three lists",
    "bridge_needs_hub": "two flags and a list across two objects",
    "hub_not_on_hub_list": "two lists contained in a third",
    "hubs_need_vpn": "three lists under one flag",
    "zero_route_not_advertised": "two fields and a literal",
    "access_port_one_vlan": "bound depends on a tag; one rule",
    "radius_needs_global_authentication": "distant places of one unit",
    "invalid_bgp_neighbor_ip": "validates an address or prefix in either family",
    "invalid_bgp_max_hop": "uses the same integer parser as multihop",
    "multihop_with_local_ip": "a bound under a condition; one rule",
    "css_enabled_needs_provider": "an enable flag and provider selection in one object",
    "lan_management_needs_ipv4": "active management depends on its address and prefix",
    "netflow_enabled_needs_collector": "non-empty condition",
    "dhcp_server_enabled_needs_pool": "an enable flag against two pool fields",
    "edge_direct_off_with_providers": "non-empty condition; one layer",
    "edge_direct_bgp_needs_segment_bgp": (
        "neighbours nested in sites, against a sibling section's presence; one layer"
    ),
    "interconnect_needs_hub_and_no_dynamic": "three fields across two objects",
    "bgp_filter_family": (
        "a relation across a filter's rules and the neighbours naming it"
    ),
    "backhaul_edges_on_cloud_action_only": (
        "a field of a model shared by three actions, allowed under one of them"
    ),
    "models_block_known": "a data table",
    "models_block_ports": "a data table",
    "lag_members": "each LAG's members across the rows of one list",
    "port_in_one_list": "a name across two lists of one holder",
    "subinterface_needs_segment": (
        "a value no item of one nested list may hold; a missing key counts"
    ),
    "secondary_ip_follows_parent": (
        "a nested item's value bound to its parent's by the item's type"
    ),
    "copy_not_overriding": "a flag value inside a presence-selected object; one layer",
    "router_advertisement_with_static_address": (
        "a field's presence against a value inside a sibling object"
    ),
    "prefix_delegated_form": (
        "four values across two nested objects fixed by a third's value, "
        "while a flag on the row holding them is on"
    ),
    "bfd_outside_global_segment": (
        "a value inside a nested object against a sibling's set of values"
    ),
    **dict.fromkeys(
        (
            "lag_addressing_pppoe",
            "subinterface_addressing_pppoe",
            "secondary_ip_static_only",
            "cell_addressing_dhcp_only",
        ),
        "one variant's subset of a shared addressing type; "
        "a narrower type would refuse typed reads of stored data",
    ),
    "profile_ntp_source_auto": (
        "one layer's subset of a field both layers share; "
        "a narrower type would refuse the edge's interface names"
    ),
}


def test_every_check_is_listed_with_why_no_declaration_fits() -> None:
    declared = {
        annotation.name
        for cls in reachable_classes(tuple(ROOTS))
        for field in schema_of(cls).fields
        for annotation in field.annotations
        if isinstance(annotation, Check)
    }
    assert declared == set(CHECKS_NO_DECLARATION_FITS)
