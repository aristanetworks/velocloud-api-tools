from typing import Final

import pytest
from pydantic import ValidationError
from pyvelo.config.load import validation_problems
from pyvelo.config.model.common import PortRange
from pyvelo.config.model.service_group import CodeRange, IcmpMatch, ServiceGroup
from pyvelo.core.json import Json

HEAD: Final[dict[str, Json]] = {"kind": "ServiceGroup", "name": "web"}


def problems(fields: dict[str, Json]) -> list[tuple[str, str]]:
    with pytest.raises(ValidationError) as caught:
        ServiceGroup.model_validate({**HEAD, **fields})
    return [(p.location, p.message) for p in validation_problems(caught.value, None)]


def test_a_group_sorts_each_protocol_and_dumps_as_written() -> None:
    group = ServiceGroup.model_validate(
        {
            **HEAD,
            "tcp": [{"low": 8000, "high": 8100}, 443, 0, 65535],
            "udp": [53],
            "icmp": [
                {"type": 3, "code": {"low": 0, "high": 5}},
                {"type": 8},
                {"type": 3},
            ],
            "icmpv6": [{"type": 128, "code": 0}],
        }
    )
    assert group.tcp == (0, 443, PortRange(low=8000, high=8100), 65535)
    assert group.icmp == (
        IcmpMatch(type=3),
        IcmpMatch(type=3, code=CodeRange(low=0, high=5)),
        IcmpMatch(type=8),
    )
    assert group.model_dump(exclude_defaults=True) == {
        **HEAD,
        "tcp": (0, 443, {"low": 8000, "high": 8100}, 65535),
        "udp": (53,),
        "icmp": ({"type": 3}, {"type": 3, "code": {"low": 0, "high": 5}}, {"type": 8}),
        "icmpv6": ({"type": 128, "code": 0},),
    }


def test_two_hundred_and_fifty_six_entries_are_allowed() -> None:
    group = ServiceGroup.model_validate(
        {**HEAD, "tcp": list(range(200)), "udp": list(range(56))}
    )
    assert len(group.tcp) + len(group.udp) == 256


TOO_HIGH_PORT: Final = "Input should be less than or equal to 65535"
TOO_HIGH_ICMP: Final = "Input should be less than or equal to 254"


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({}, [("", "the group is empty; list tcp, udp, icmp or icmpv6 entries")]),
        (
            {"tcp": []},
            [("", "the group is empty; list tcp, udp, icmp or icmpv6 entries")],
        ),
        ({"tcp": list(range(257))}, [("", "the group lists 257 entries; at most 256")]),
        (
            {"tcp": [443, 22, 443]},
            [("tcp", "listed more than once: 443; list each once")],
        ),
        (
            {"udp": [{"low": 1, "high": 2}, {"low": 1, "high": 2}]},
            [("udp", "listed more than once: {low: 1, high: 2}; list each once")],
        ),
        (
            {"icmp": [{"type": 3, "code": 4}, {"type": 3, "code": 4}]},
            [("icmp", "listed more than once: {type: 3, code: 4}; list each once")],
        ),
        ({"tcp": [65536]}, [('tcp["0"].number', TOO_HIGH_PORT)]),
        (
            {"tcp": [-1]},
            [('tcp["0"].number', "Input should be greater than or equal to 0")],
        ),
        (
            {"tcp": [{"low": 8100, "high": 8000}]},
            [('tcp["0"].range', "low is above high; write {low: 8000, high: 8100}")],
        ),
        (
            {"udp": [{"low": 53, "high": 53}]},
            [('udp["0"].range', "a range of one value; write 53")],
        ),
        (
            {"tcp": [{"low": 0, "high": 65536}]},
            [('tcp["0"].range.high', TOO_HIGH_PORT)],
        ),
        ({"tcp": [True]}, [('tcp["0"].number', "Input should be a valid integer")]),
        ({"tcp": ["443"]}, [('tcp["0"].number', "Input should be a valid integer")]),
        ({"icmp": [{"type": 255}]}, [('icmp["0"].type', TOO_HIGH_ICMP)]),
        (
            {"icmpv6": [{"type": 1, "code": 255}]},
            [('icmpv6["0"].code.number', TOO_HIGH_ICMP)],
        ),
        (
            {"icmp": [{"type": 3, "code": {"low": 5, "high": 0}}]},
            [('icmp["0"].code.range', "low is above high; write {low: 0, high: 5}")],
        ),
        (
            {"icmp": [{"type": 3, "code": {"low": 4, "high": 4}}]},
            [('icmp["0"].code.range', "a range of one value; write 4")],
        ),
    ],
)
def test_a_group_the_ui_cannot_make_is_refused(
    fields: dict[str, Json], expected: list[tuple[str, str]]
) -> None:
    assert problems(fields) == expected
