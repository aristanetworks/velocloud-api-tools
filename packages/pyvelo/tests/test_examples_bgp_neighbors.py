import csv
import io
import json

import pytest
from pyvelo.testing import MockVcoClient, make_module_json
from pyvelo_examples import get_bgp_neighbors as example


@pytest.fixture
def bgp_client() -> MockVcoClient:
    client = MockVcoClient()
    global_segment = {"segmentId": 0, "name": "Global Segment"}
    guest_segment = {"segmentId": 1, "name": "Guest"}
    edge_segments = [
        {"segment": global_segment},
        {
            "segment": guest_segment,
            "bgp": {
                "enabled": True,
                "override": True,
                "neighbors": [{"neighborIp": "192.0.2.3", "neighborAS": "65003"}],
            },
        },
    ]
    profile_segments = [
        {
            "segment": global_segment,
            "bgp": {
                "enabled": True,
                "neighbors": [
                    {"neighborIp": "192.0.2.1", "neighborAS": "65000"},
                    {
                        "neighborIp": "192.0.2.1",
                        "neighborAS": "65001",
                        "localIP": "192.0.2.10",
                        "maxHop": "5",
                        "enableBfd": True,
                    },
                ],
                "v6Detail": {
                    "neighbors": [
                        {
                            "neighborIp": "2001:db8::1",
                            "neighborAS": "65002",
                            "localIP": "2001:db8::10",
                            "uplink": True,
                        },
                    ],
                },
            },
        },
        {
            "segment": guest_segment,
            "bgp": {
                "enabled": True,
                "neighbors": [{"neighborIp": "192.0.2.4", "neighborAS": "65004"}],
            },
        },
    ]
    lan = {
        "networks": [
            {"name": "Guest", "vlanId": 1, "segmentId": 1, "interfaces": ["GE1"]}
        ]
    }
    for config_id, segments in ((100, edge_segments), (200, profile_segments)):
        client.store.add_configuration(
            {
                "id": config_id,
                "name": f"config-{config_id}",
                "modules": [
                    make_module_json(
                        "deviceSettings",
                        {"lan": lan, "segments": segments},
                        module_id=config_id + 1,
                        configuration_id=config_id,
                    )
                ],
            }
        )
    client.store.add_stack(100, 200, edge_id=10)
    return client


@pytest.mark.asyncio
@pytest.mark.parametrize("segment", [None, "Global Segment"])
async def test_collects_effective_neighbors(
    bgp_client: MockVcoClient, segment: str | None
) -> None:
    async with bgp_client:
        rows = await example.collect_bgp_neighbors(bgp_client, 10, "edge", 20, segment)

    expected = [
        example.BgpNeighborRow(
            "edge",
            10,
            "Global Segment",
            "192.0.2.1",
            65001,
            "192.0.2.10",
            bfd=True,
            uplink=False,
            max_hop=5,
        ),
        example.BgpNeighborRow(
            "edge",
            10,
            "Global Segment",
            "2001:db8::1",
            65002,
            "2001:db8::10",
            bfd=False,
            uplink=True,
            max_hop=1,
        ),
    ]
    if segment is None:
        expected.append(
            example.BgpNeighborRow(
                "edge",
                10,
                "Guest",
                "192.0.2.3",
                65003,
                "",
                bfd=False,
                uplink=False,
                max_hop=1,
            )
        )
    assert rows == expected


def test_renderers_print_ipv6_neighbors(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "132")
    rows = [
        example.BgpNeighborRow(
            "edge",
            10,
            "Global Segment",
            "2001:db8::1",
            65002,
            "2001:db8::10",
            bfd=False,
            uplink=True,
            max_hop=1,
        )
    ]

    example.output_table(rows, 20, "vco.example.test")
    table = capsys.readouterr().out
    assert "2001:db8::1" in table
    assert "65002" in table

    example.output_csv(rows)
    csv_row = next(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert csv_row["neighbor_ip"] == "2001:db8::1"
    assert csv_row["local_ip"] == "2001:db8::10"
    assert csv_row["neighbor_as"] == "65002"

    example.output_json(rows)
    json_row: object = json.loads(capsys.readouterr().out)
    assert json_row == [
        {
            "edge_name": "edge",
            "edge_id": 10,
            "segment": "Global Segment",
            "neighbor_ip": "2001:db8::1",
            "neighbor_as": 65002,
            "local_ip": "2001:db8::10",
            "bfd": False,
            "uplink": True,
            "max_hop": 1,
        }
    ]
