import ast
import pkgutil
import re
from pathlib import Path

import pytest
from pyvelo.client import VcoClient, groups
from pyvelo.client.catalog import catalog
from pyvelo.client.method_classes import READ_METHODS, WRITE_METHODS
from pyvelo.client.protocol import group_for, group_types


def test_each_module_exposes_one_matching_group() -> None:
    expected = {module.name for module in pkgutil.iter_modules(groups.__path__)}
    declared = dict(group_types())
    assert set(declared) == expected
    client = VcoClient("example.invalid", "test")
    for name, group in declared.items():
        assert group.__module__ == f"pyvelo.client.groups.{name}"
        assert isinstance(vars(client)[name], group)
        assert group_for(client, group) is vars(client)[name]
        for member in vars(group):
            if not member.startswith("_") and not member.isupper():
                assert f"{name}.{member}" in catalog()
                assert member not in dir(client)


def test_group_lookup_rejects_a_misbound_client_attribute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = VcoClient("example.invalid", "test")
    owner = type(client.edge)
    monkeypatch.setattr(client, "edge", client.enterprise)
    with pytest.raises(TypeError, match=r"edge.*EdgeGroup"):
        _ = group_for(client, owner)


def test_all_portal_methods_are_classified_and_match_read_only_enforcement() -> None:
    methods = set[str]()
    for entry in catalog().values():
        if entry.transport != "portal":
            continue
        method = entry.method
        assert method is not None
        assert re.fullmatch(r"[a-zA-Z]+/[a-z][a-zA-Z0-9]+", method)
        prefix = re.sub(r"(?<!^)([A-Z])", r"_\1", method.split("/")[0]).lower()
        assert entry.name.startswith(prefix + ".")
        assert (method in READ_METHODS) == (entry.attributes.effect == "read"), (
            entry.name
        )
        methods.add(method)
    assert methods == READ_METHODS | WRITE_METHODS


@pytest.mark.parametrize("name", sorted(catalog()))
def test_bound_operations_can_be_sent(name: str) -> None:
    entry = catalog()[name]
    client = VcoClient("example.invalid", "test")
    group, _, member = name.rpartition(".")
    owner = vars(client)[group] if group else client
    operation: object = getattr(owner, member)
    assert callable(operation) or entry.transport == "search"
    if entry.transport == "portal":
        assert "send" in dir(operation)


def test_only_the_declared_counts_are_available() -> None:
    client = VcoClient("example.invalid", "test")
    counted = {
        name
        for name in catalog()
        if "." in name
        and "count"
        in dir(getattr(vars(client)[name.split(".")[0]], name.split(".")[1]))
    }
    assert counted == {
        "enterprise.get_enterprise_edge_list",
        "monitoring.get_link_degradation_details",
        "software_update.get_firmware_updates_list",
        "software_update.get_software_updates_list",
    }


def test_only_the_transport_and_declarations_can_send_requests() -> None:
    src = Path(next(iter(groups.__path__))).parent
    found = []
    for path in src.parent.rglob("*.py"):
        if path == src / "endpoints.py":
            continue
        for fn in ast.walk(ast.parse(path.read_text())):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if path == src / "protocol.py" and fn.name in {
                "portal",
                "portal_list",
                "paged",
                "portal_paginated",
                "search",
            }:
                continue
            for call in ast.walk(fn):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr
                    in {"portal", "portal_list", "paged", "portal_paginated", "search"}
                ):
                    if call.func.attr == "search" and ast.unparse(
                        call.func.value
                    ) not in {"self", "client", "self.client"}:
                        continue
                    found.append((path.name, fn.name, call.lineno))
    assert not found
