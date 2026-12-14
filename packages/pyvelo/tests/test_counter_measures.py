from collections.abc import Callable

import pytest
from pyvelo.frames._interface import interface_measure
from pyvelo.frames._link import link_measure
from pyvelo.frames._nni import nni_measure
from pyvelo.frames._nsd import nsd_measure
from pyvelo.frames._path import path_measure
from pyvelo.frames.columns import Col

BUILDERS: list[Callable[[str], Col]] = [
    link_measure,
    interface_measure,
    nni_measure,
    path_measure,
    nsd_measure,
]


@pytest.mark.parametrize("build", BUILDERS)
@pytest.mark.parametrize(
    "name", ["bytes", "total_bytes_rx", "total_encrypted_bytes", "foo_bytes_rx"]
)
def test_counter_names_outside_the_rule_raise(
    build: Callable[[str], Col], name: str
) -> None:
    with pytest.raises(KeyError):
        build(name)


@pytest.mark.parametrize(
    ("build", "name", "description"),
    [
        (link_measure, "total_bytes", "Bytes in both directions."),
        (interface_measure, "dropped_tx", "Dropped packets sent."),
        (nni_measure, "drops_rx", "Dropped packets received."),
        (
            path_measure,
            "encrypted_packets_tx",
            "Encrypted packets the source link sent on the path.",
        ),
        (
            nsd_measure,
            "bytes_rx",
            "Bytes the reporting end received through the tunnel.",
        ),
    ],
)
def test_counter_descriptions(
    build: Callable[[str], Col], name: str, description: str
) -> None:
    col = build(name)
    assert (col.meta.stat, col.meta.agg, col.meta.description) == (
        "sum",
        "sum",
        description,
    )
