import csv
import io
import json
import sys

import pytest
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgesItem
from pyvelo.testing import MockVcoClient, make_module_json
from pyvelo_examples import get_bgp_neighbors as example


def _bgp_client(*, model_network: bool = False) -> MockVcoClient:
    client = MockVcoClient(
        edges=[
            GetEnterpriseEdgesItem.model_validate(
                {"id": 10, "name": "edge", "modelNumber": "edge500"}
            )
        ]
    )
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
    edge_data = {"lan": lan, "segments": edge_segments}
    profile_data: dict[str, object] = {"lan": lan, "segments": profile_segments}
    if model_network:
        edge_data["lan"] = {}
        profile_data["lan"] = {}
        profile_data["models"] = {
            "edge500": {"routedInterfaces": [], "lan": {"interfaces": [], **lan}}
        }
    for config_id, data in ((100, edge_data), (200, profile_data)):
        client.store.add_configuration(
            {
                "id": config_id,
                "name": f"config-{config_id}",
                "modules": [
                    make_module_json(
                        "deviceSettings",
                        data,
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
async def test_collects_effective_neighbors(segment: str | None) -> None:
    async with _bgp_client() as bgp_client:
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


@pytest.mark.asyncio
async def test_cli_uses_the_edge_model_to_include_its_active_segments(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bgp_client = _bgp_client(model_network=True)
    monkeypatch.setattr(example, "VcoClient", lambda *_args, **_kwargs: bgp_client)
    monkeypatch.setattr(
        example, "get_vco_credentials", lambda _env: ("vco.example.test", "test-token")
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "get_bgp_neighbors",
            "--enterprise-id",
            "20",
            "--segment",
            "Guest",
            "--format",
            "json",
        ],
    )

    await example.main()

    output = capsys.readouterr().out
    assert output
    rows: object = json.loads(output)
    assert rows == [
        {
            "edge_name": "edge",
            "edge_id": 10,
            "segment": "Guest",
            "neighbor_ip": "192.0.2.3",
            "neighbor_as": 65003,
            "local_ip": "",
            "bfd": False,
            "uplink": False,
            "max_hop": 1,
        }
    ]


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
