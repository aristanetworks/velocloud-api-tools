import csv
import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgesItem
from pyvelo.testing import MockVcoClient
from pyvelo_examples import interface_status_csv as example


@pytest.mark.parametrize(
    ("inventory", "expected_exit", "expected_statuses"),
    [
        ((), 1, {}),
        (("OFFLINE",), 1, {"edge-1": "skipped"}),
        (("CONNECTED", "OFFLINE"), 0, {"edge-1": "ok", "edge-2": "skipped"}),
        (("CONNECTED", "CONNECTED"), 1, {"edge-1": "ok", "edge-2": "failed"}),
    ],
    ids=["empty", "disconnected", "partial-success", "partial-failure"],
)
def test_cli_reports_diagnostic_outcome(
    inventory: tuple[str, ...],
    expected_exit: int,
    expected_statuses: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    edges = [
        GetEnterpriseEdgesItem.model_validate(
            {
                "id": edge_id,
                "name": f"edge-{edge_id}",
                "edgeState": state,
                "logicalId": str(UUID(int=edge_id)),
            }
        )
        for edge_id, state in enumerate(inventory, start=1)
    ]
    client = MockVcoClient(edges=edges)

    async def run_diagnostic(
        logical_id: UUID,
        _diagnostic: str,
        *,
        resformat: str,
        timeout: float,  # noqa: ASYNC109 (matches the client call)
    ) -> object:
        assert resformat == "JSON"
        assert timeout == 60.0
        assert inventory[logical_id.int - 1] == "CONNECTED"
        if logical_id.int == 2:
            return {"results": {"processStatus": 1}}
        return {
            "results": {
                "processStatus": 0,
                "output": json.dumps(
                    {
                        "INTERFACE_STATUS": {
                            "result": {
                                "routed_interface": [{"name": "GE1", "ip": "192.0.2.1"}]
                            }
                        }
                    }
                ),
            }
        }

    monkeypatch.setattr(
        client,
        "websocket",
        lambda: nullcontext(SimpleNamespace(run_diagnostic=run_diagnostic)),
    )
    monkeypatch.setattr(example, "VcoClient", lambda *_args, **_kwargs: client)
    monkeypatch.setattr(
        example, "get_vco_credentials", lambda _env: ("vco.example.test", "test-token")
    )

    output = tmp_path / "interface_status.csv"
    exit_status = example.main(
        ["--enterprise-id", "20", "--output", str(output), "--verbose"]
    )

    with output.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        rows = {row["edge_name"]: row for row in reader}
        assert "status" in (reader.fieldnames or [])
    assert {name: row["status"] for name, row in rows.items()} == expected_statuses
    if expected_statuses.get("edge-1") == "ok":
        assert rows["edge-1"]["interface"] == "GE1"
        assert rows["edge-1"]["ip"] == "192.0.2.1"
    assert exit_status == expected_exit
