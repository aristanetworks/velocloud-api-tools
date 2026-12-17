import inspect
import typing
from typing import get_args

import pytest
from pyvelo.frames.meta import FrameEntity
from pyvelo.frames.reader import FrameReader
from pyvelo.frames.refs import Identified, read_inputs

ENTITY_NAMES = frozenset(get_args(FrameEntity.__value__))
PUBLIC_READS = sorted(
    name
    for name, _ in inspect.getmembers(FrameReader, inspect.isfunction)
    if not name.startswith("_")
)


def _is_id_parameter(name: str) -> bool:
    return name.endswith(("_id", "_ids")) or name in {"links", "paths", "nnis"}


def _id_parameters(method_name: str) -> list[str]:
    method = getattr(FrameReader, method_name)
    return [
        name for name in inspect.signature(method).parameters if _is_id_parameter(name)
    ]


@pytest.mark.parametrize("method_name", PUBLIC_READS)
def test_type_hints_resolve_on_every_public_read(method_name: str) -> None:
    hints = typing.get_type_hints(
        getattr(FrameReader, method_name), include_extras=True
    )
    assert "return" in hints


@pytest.mark.parametrize("method_name", PUBLIC_READS)
def test_every_id_parameter_names_its_entity(method_name: str) -> None:
    inputs = read_inputs(getattr(FrameReader, method_name))
    for name in _id_parameters(method_name):
        assert name in inputs, f"{method_name}.{name}"
        assert inputs[name].entity in ENTITY_NAMES


def test_some_reads_have_id_parameters() -> None:
    assert sum(bool(_id_parameters(name)) for name in PUBLIC_READS) > 15


@pytest.mark.parametrize(
    ("method_name", "parameter", "expected"),
    [
        ("get_edge_flow_metrics", "edge_id", Identified("edge", many=False)),
        ("get_gateway_health_metrics", "gateway_id", Identified("gateway", many=False)),
        ("get_edge_link_metrics", "links", Identified("link", many=True)),
        ("get_edge_path_metrics", "peer_logical_id", Identified("peer", many=False)),
        ("get_edge_path_series", "paths", Identified("path", many=True)),
        ("get_nsd_tunnel_metrics", "nsd_logical_id", Identified("nsd", many=False)),
        ("get_nsd_tunnel_metrics", "edge_id", Identified("edge", many=False)),
        (
            "get_enterprise_firewall_metrics",
            "edge_logical_ids",
            Identified("edge", many=True),
        ),
        ("get_nni_series", "nnis", Identified("nni", many=True)),
    ],
)
def test_named_parameters_carry_the_expected_entity(
    method_name: str, parameter: str, expected: Identified
) -> None:
    assert read_inputs(getattr(FrameReader, method_name))[parameter] == expected


def test_arguments_that_are_not_ids_carry_nothing() -> None:
    inputs = read_inputs(FrameReader.get_edge_flow_metrics)
    assert set(inputs) == {"edge_id"}
