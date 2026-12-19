"""Introspection-based wiring tests for all VCO client operations.

Auto-discovers all operation methods from VcoClientProtocol's mixin hierarchy
and verifies they follow expected signature patterns. These tests expand
automatically as new operations are added — no manual test registration needed.
"""

import ast
import inspect
import typing
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar, cast

import pytest
import pyvelo.client.operations as ops_pkg
from pyvelo.client.paged import Paged
from pyvelo.client.protocol import VcoClientProtocol

# ---------------------------------------------------------------------------
# Discovery helpers
# ---------------------------------------------------------------------------

_MIXIN_CLASSES: list[type[object]] = [
    cls for cls in inspect.getmro(VcoClientProtocol) if cls.__name__.endswith("Mixin")
]


def _discover_operations() -> list[tuple[str, type[object], str]]:
    """Yield (method_name, mixin_class, qualified_name) for all operations."""
    ops: list[tuple[str, type[object], str]] = []
    for mixin in _MIXIN_CLASSES:
        for name in sorted(vars(mixin)):
            if name.startswith("_"):
                continue
            attr = cast("object", getattr(mixin, name))
            if callable(attr):
                ops.append((name, mixin, f"{mixin.__name__}.{name}"))
    return ops


_ALL_OPERATIONS = _discover_operations()


def _returns_paged(method: Callable[..., object]) -> bool:
    annotation = inspect.signature(method).return_annotation
    return (
        str(annotation).startswith("Paged[") or typing.get_origin(annotation) is Paged
    )


_PAGED_OPERATIONS = {
    "EnterpriseMixin.get_enterprise_edges",
    "EnterpriseMixin.get_enterprise_edge_links",
    "EnterpriseMixin.get_enterprise_edge_list",
    "EnterpriseMixin.get_enterprise_alerts",
    "EventMixin.get_enterprise_events",
    "EventMixin.get_operator_events",
    "EventMixin.get_proxy_events",
    "SoftwareUpdateMixin.get_software_updates_list",
    "SoftwareUpdateMixin.get_firmware_updates_list",
    "MonitoringMixin.get_link_degradation_details",
    "MetricsMixin.get_edge_flow_visibility_metrics",
    "MonitoringMixin.get_wss_location_creation_status",
    "FirewallMixin.get_firewall_logs",
}


def _operation_signature(method: Callable[..., object]) -> inspect.Signature:
    # Don't evaluate annotations: operation modules use postponed (string)
    # annotations with TYPE_CHECKING-only imports, and we only need presence.
    return inspect.signature(method)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestOperationDiscovery:
    def test_mixins_found(self) -> None:
        """VcoClientProtocol should compose multiple operation mixins."""
        assert len(_MIXIN_CLASSES) > 20, (
            f"Expected 20+ mixins, found {len(_MIXIN_CLASSES)}"
        )

    def test_operations_found(self) -> None:
        """Should discover a large number of operation methods."""
        assert len(_ALL_OPERATIONS) > 200, (
            f"Expected 200+ operations, found {len(_ALL_OPERATIONS)}"
        )


class TestSignatureConformance:
    # Factory methods that return context managers rather than coroutines.
    _SYNC_FACTORIES: ClassVar[set[str]] = {"RemoteDiagnosticsMixin.websocket"}

    @pytest.mark.parametrize(
        ("method_name", "mixin", "qualified"),
        _ALL_OPERATIONS,
        ids=[q for _, _, q in _ALL_OPERATIONS],
    )
    def test_operation_is_async(
        self, method_name: str, mixin: type[object], qualified: str
    ) -> None:
        """All operations should be async (except known sync factories)."""
        if qualified in self._SYNC_FACTORIES:
            pytest.skip(f"{qualified} is a sync factory, not a coroutine")
        method = cast("Callable[..., object]", getattr(mixin, method_name))
        if _returns_paged(method):
            assert not inspect.iscoroutinefunction(method), f"{qualified} is async"
            return
        if qualified == "EventMixin.stream_events":
            assert inspect.isasyncgenfunction(method)
            return
        assert inspect.iscoroutinefunction(method), f"{qualified} is not async"

    def test_exactly_the_paged_wrappers_return_paged(self) -> None:
        found = {
            qualified
            for name, mixin, qualified in _ALL_OPERATIONS
            if _returns_paged(cast("Callable[..., object]", getattr(mixin, name)))
        }
        assert found == _PAGED_OPERATIONS

    @pytest.mark.parametrize(
        ("method_name", "mixin", "qualified"),
        _ALL_OPERATIONS,
        ids=[q for _, _, q in _ALL_OPERATIONS],
    )
    def test_operation_has_return_annotation(
        self, method_name: str, mixin: type[object], qualified: str
    ) -> None:
        """All operations should declare a return type."""
        method = cast("Callable[..., object]", getattr(mixin, method_name))
        sig = _operation_signature(method)
        assert cast("object", sig.return_annotation) is not inspect.Parameter.empty, (
            f"{qualified} has no return type annotation"
        )

    @pytest.mark.parametrize(
        ("method_name", "mixin", "qualified"),
        _ALL_OPERATIONS,
        ids=[q for _, _, q in _ALL_OPERATIONS],
    )
    def test_operation_has_self_parameter(
        self, method_name: str, mixin: type[object], qualified: str
    ) -> None:
        """All operations should have 'self' as first parameter."""
        method = cast("Callable[..., object]", getattr(mixin, method_name))
        sig = _operation_signature(method)
        params = list(sig.parameters.keys())
        assert len(params) >= 1, f"{qualified} missing 'self' parameter"
        assert params[0] == "self", f"{qualified} missing 'self' parameter"


# ---------------------------------------------------------------------------
# AST-based portal/rest string extraction
# ---------------------------------------------------------------------------

_OPERATIONS_DIR = (
    Path(__file__).resolve().parent.parent / "src" / "pyvelo" / "client" / "operations"
)


def _declared_methods(source_path: Path) -> list[tuple[str, str, int]]:
    return [
        ("declared", node.args[0].value, node.lineno)
        for node in ast.walk(ast.parse(source_path.read_text()))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "vco_method"
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    ]


def _extract_api_calls(source_path: Path) -> list[tuple[str, str, int]]:
    """Extract (call_type, method_string, lineno) from portal()/rest() calls.

    Parses AST to find literal strings passed as the first argument to
    self.portal(), self.portal_list(), self.rest(), or self.rest_list().
    """
    tree = ast.parse(source_path.read_text())
    calls: list[tuple[str, str, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        if func.attr not in (
            "portal",
            "portal_list",
            "paged",
            "rest",
            "rest_list",
        ):
            continue

        # For portal: first arg is the method string
        # For rest/rest_list: first arg is HTTP method, second is the path
        if func.attr in ("portal", "portal_list", "paged"):
            if (
                node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                calls.append(("portal", node.args[0].value, node.lineno))
        elif (
            func.attr in ("rest", "rest_list")
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Constant)
        ):
            http_method = node.args[0].value
            # Path may be an f-string or constant
            if isinstance(node.args[1], ast.Constant) and isinstance(
                node.args[1].value, str
            ):
                calls.append(
                    ("rest", f"{http_method} {node.args[1].value}", node.lineno)
                )
            elif isinstance(node.args[1], ast.JoinedStr):
                calls.append(("rest", f"{http_method} <f-string>", node.lineno))
    return calls


def _collect_all_api_calls() -> list[tuple[str, str, str, int]]:
    """Collect all portal/rest calls across all operation files.

    Returns (file_stem, call_type, method_string, lineno).
    """
    results: list[tuple[str, str, str, int]] = []
    for py_file in sorted(_OPERATIONS_DIR.rglob("*.py")):
        if py_file.name.startswith("_"):
            continue
        found = [*_extract_api_calls(py_file), *_declared_methods(py_file)]
        for call_type, method_str, lineno in found:
            rel = py_file.relative_to(_OPERATIONS_DIR)
            results.append((str(rel), call_type, method_str, lineno))
    return results


_ALL_API_CALLS = _collect_all_api_calls()

_GROUP_METHOD_CALLS = frozenset({"portal", "declared"})


class TestPortalMethodNames:
    def test_api_calls_discovered(self) -> None:
        """Should discover portal/rest calls across operation files."""
        assert len(_ALL_API_CALLS) > 100, (
            f"Expected 100+ API calls, found {len(_ALL_API_CALLS)}"
        )

    @pytest.mark.parametrize(
        ("file", "call_type", "method_str", "lineno"),
        [c for c in _ALL_API_CALLS if c[1] in _GROUP_METHOD_CALLS],
        ids=[f"{c[0]}:{c[3]}" for c in _ALL_API_CALLS if c[1] in _GROUP_METHOD_CALLS],
    )
    def test_portal_method_format(
        self, file: str, call_type: str, method_str: str, lineno: int
    ) -> None:
        """Portal method strings should follow 'domain/methodName' format."""
        assert call_type in _GROUP_METHOD_CALLS
        parts = method_str.split("/")
        assert len(parts) == 2, (
            f"{file}:{lineno}: portal method '{method_str}' "
            "should be 'domain/methodName'"
        )
        domain, method_name = parts
        assert domain.isalpha(), (
            f"{file}:{lineno}: domain '{domain}' should be lowercase alpha"
        )
        assert domain[0].islower(), (
            f"{file}:{lineno}: domain '{domain}' should be lowercase alpha"
        )
        assert method_name[0].islower(), (
            f"{file}:{lineno}: method name '{method_name}' should start lowercase"
        )

    @pytest.mark.parametrize(
        ("file", "call_type", "method_str", "lineno"),
        [c for c in _ALL_API_CALLS if c[1] == "rest"],
        ids=[f"{c[0]}:{c[3]}" for c in _ALL_API_CALLS if c[1] == "rest"],
    )
    def test_rest_method_format(
        self, file: str, call_type: str, method_str: str, lineno: int
    ) -> None:
        """REST calls should use valid HTTP methods."""
        assert call_type == "rest"
        http_method = method_str.split(" ", 1)[0]
        assert http_method in (
            "GET",
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
        ), f"{file}:{lineno}: invalid HTTP method '{http_method}'"


class TestNoOrphanedMixins:
    def test_all_mixins_composed(self) -> None:
        """Every *Mixin class in operations/ should appear in the MRO.

        The MRO is VcoClientProtocol's.
        """
        composed_names = {cls.__name__ for cls in _MIXIN_CLASSES}

        # Find all mixin classes defined in operation files via import
        ops_init = Path(ops_pkg.__file__)
        declared: set[str] = set()
        for py_file in sorted(ops_init.parent.rglob("*.py")):
            if py_file.name.startswith("_"):
                continue
            tree = ast.parse(py_file.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef) and node.name.endswith("Mixin"):
                    declared.add(node.name)

        orphaned = declared - composed_names
        assert not orphaned, (
            f"Mixin(s) defined but not composed into VcoClientProtocol: {orphaned}"
        )


_TRANSPORT_CALLS = frozenset(
    {
        "portal",
        "portal_list",
        "portal_paginated",
        "paged",
        "rest",
        "rest_list",
        "search",
    }
)


def _transport_calls_outside_mixins(source_path: Path) -> list[str]:
    """Each call of the transport in *source_path* that no mixin's method makes.

    As ``"<call> at line <n>"``.
    """
    tree = ast.parse(source_path.read_text())
    in_mixins = {
        id(node)
        for mixin in ast.walk(tree)
        if isinstance(mixin, ast.ClassDef) and mixin.name.endswith("Mixin")
        for node in ast.walk(mixin)
    }
    return [
        f"{node.func.attr} at line {node.lineno}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _TRANSPORT_CALLS
        and id(node) not in in_mixins
    ]


def test_every_api_call_is_an_operation_of_a_mixin() -> None:
    """A request is sent only by a mixin's operation, never by a helper beside it.

    A helper that sends its own request is a second route to the same call,
    which the operation's changes do not reach.
    """
    found = {
        str(path.relative_to(_OPERATIONS_DIR)): calls
        for path in sorted(_OPERATIONS_DIR.rglob("*.py"))
        if (calls := _transport_calls_outside_mixins(path))
    }
    assert found == {}


def _operation_named(node: ast.expr) -> str:
    match node:
        case ast.Attribute(attr=name) | ast.Name(id=name):
            return name
        case _:
            return ast.unparse(node)


def _foreign_methods_sent(source_path: Path) -> list[str]:
    tree = ast.parse(source_path.read_text())
    return [
        f"{function.name} sends the method of {named}"
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef)
        for statement in function.body
        for node in ast.walk(statement)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "vco_method_of"
        and (named := _operation_named(node.args[0])) != function.name
    ]


def test_an_operation_sends_the_vco_method_it_declares() -> None:
    found = {
        str(path.relative_to(_OPERATIONS_DIR)): sent
        for path in sorted(_OPERATIONS_DIR.rglob("*.py"))
        if (sent := _foreign_methods_sent(path))
    }
    assert found == {}
