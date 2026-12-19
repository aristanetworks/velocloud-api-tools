import asyncio
import shutil
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import converged, run, sent_since, writes
from fake_vco import FakeVco
from fake_vco_renames import UPDATE_GROUP
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import GetObjectGroups, UpdateObjectGroup
from pyvelo.config.__main__ import main
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import ServiceGroup
from pyvelo.config.model.common import PortRange
from pyvelo.config.model.service_group import IcmpMatch
from pyvelo.core.json import Json
from schedule_documents import GROUP_ONLY
from schedule_helpers import HUB_AND_SPOKES

WEB: Final = ServiceGroup(kind="ServiceGroup", name="web", tcp=(443,), udp=(53,))
WEB_FILE: Final = "objects/service-groups/web.yaml"
WEB_TEXT: Final = "kind: ServiceGroup\nname: web\ntcp: [443]\nudp: [53]\n"
TCP_443: Final[dict[str, Json]] = {"proto": 6, "port_low": 443, "port_high": 443}
UDP_53: Final[dict[str, Json]] = {"proto": 17, "port_low": 53, "port_high": 53}
ECHO: Final[dict[str, Json]] = {
    "proto": 1,
    "type": 8,
    "code_low": None,
    "code_high": None,
}


def only(*groups: ServiceGroup) -> Documents:
    return replace(
        GROUP_ONLY, address_groups={}, service_groups={g.name: g for g in groups}
    )


async def port_groups(fake: FakeVco) -> list[tuple[str, list[Json]]]:
    rows = await fake.client().get_object_group_rows(
        GetObjectGroups(enterprise_id=1, type_=ObjectGroupType.PORT_GROUP)
    )
    return [(row["name"], row["data"]) for row in rows]


async def applies(fake: FakeVco, docs: Documents, root: Path) -> list[str]:
    since = len(fake.calls)
    report = await run(fake, docs, root)
    assert report.ok, report
    assert await converged(fake, docs, root)
    return [m for m, _ in sent_since(fake, since)]


async def test_a_service_group_is_created_changed_renamed_and_deleted(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    assert await applies(fake, only(WEB), tmp_path) == ["enterprise/insertObjectGroup"]
    assert await port_groups(fake) == [("web", [TCP_443, UDP_53])]

    changed = WEB.model_copy(
        update={"tcp": (PortRange(low=8000, high=8100),), "icmp": (IcmpMatch(type=8),)}
    )
    since = len(fake.calls)
    assert await applies(fake, only(changed), tmp_path) == [UPDATE_GROUP]
    assert all("name" not in params for _, params in sent_since(fake, since))
    ports = {"proto": 6, "port_low": 8000, "port_high": 8100}
    assert await port_groups(fake) == [("web", [ports, UDP_53, ECHO])]

    renamed = changed.model_copy(update={"name": "web-2", "renamed_from": "web"})
    since = len(fake.calls)
    assert await applies(fake, only(renamed), tmp_path) == [UPDATE_GROUP]
    assert [p["name"] for _, p in sent_since(fake, since)] == ["web-2"]
    assert await port_groups(fake) == [("web-2", [ports, UDP_53, ECHO])]

    assert await applies(fake, only(), tmp_path) == ["enterprise/deleteObjectGroup"]
    assert await port_groups(fake) == []


async def test_swapping_130_udp_ports_for_130_tcp_ports_sends_one_update_of_130_rows(
    tmp_path: Path,
) -> None:
    fake, ports = FakeVco(), tuple(range(1000, 1130))
    udp = WEB.model_copy(update={"tcp": (), "udp": ports})
    _ = await applies(fake, only(udp), tmp_path)
    since = len(fake.calls)
    tcp = WEB.model_copy(update={"tcp": ports, "udp": ()})
    assert await applies(fake, only(tcp), tmp_path) == [UPDATE_GROUP]
    [(_, params)] = sent_since(fake, since)
    assert params["data"] == [
        {"proto": 6, "port_low": port, "port_high": port} for port in ports
    ]


def web_folder(root: Path) -> Path:
    folder = root / "docs"
    (folder / WEB_FILE).parent.mkdir(parents=True)
    _ = shutil.copyfile(HUB_AND_SPOKES / "target.yaml", folder / "target.yaml")
    _ = (folder / WEB_FILE).write_text(WEB_TEXT)
    return folder


async def edit_web(fake: FakeVco, data: list[dict[str, Json]]) -> None:
    ((number, name),) = [
        (row["id"], row["name"])
        for row in await fake.client().get_object_group_rows(
            GetObjectGroups(enterprise_id=1, type_=ObjectGroupType.PORT_GROUP)
        )
    ]
    _ = await fake.client().update_object_group(
        UpdateObjectGroup(id_=number, name=name, data=data, enterprise_id=1)
    )


def applied_web(root: Path) -> tuple[FakeVco, list[str]]:
    fake, folder = FakeVco(), web_folder(root)
    common = [str(folder), "--state", str(root / "state")]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    return fake, common


def test_a_vco_reorder_of_a_groups_rows_is_no_drift(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, common = applied_web(tmp_path)
    asyncio.run(edit_web(fake, [UDP_53, TCP_443]))
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 0
    assert capsys.readouterr().out == ""


def test_rollback_selected_with_service_group_writes_the_files_back(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, common = applied_web(tmp_path)
    asyncio.run(edit_web(fake, [TCP_443, ECHO]))
    _ = capsys.readouterr()
    nothing = ["rollback", *common, "service-group", "web", "tcp", "--commit", "c2"]
    assert main(nothing, client=fake.client()) == 3
    assert capsys.readouterr().out == (
        "refused: ServiceGroup web tcp: no drift or conflict to rollback\n"
    )
    back = ["rollback", *common, "service-group", "web", "--commit", "c2"]
    assert main(back, client=fake.client()) == 0
    assert capsys.readouterr().out == (
        "build\n  1. update ServiceGroup web icmp\n  2. update ServiceGroup web udp\n"
    )
    assert asyncio.run(port_groups(fake)) == [("web", [TCP_443, UDP_53])]
    assert main(["drift", *common], client=fake.client()) == 0


def test_adopt_selected_with_service_group_writes_a_file_that_loads(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, common = applied_web(tmp_path)
    asyncio.run(edit_web(fake, [TCP_443, ECHO]))
    _ = capsys.readouterr()
    sent = len(writes(fake))
    assert main(["adopt", *common, "service-group", "web"], client=fake.client()) == 0
    assert capsys.readouterr().out == f"adopted {WEB_FILE}: icmp, udp\n"
    folder = Path(common[0])
    assert (folder / WEB_FILE).read_text() == (
        "kind: ServiceGroup\nname: web\ntcp: [443]\nudp: []\nicmp:\n  - {type: 8}\n"
    )
    loaded = load_documents(folder).service_groups["web"]
    assert loaded == WEB.model_copy(update={"udp": (), "icmp": (IcmpMatch(type=8),)})
    assert main(["apply", *common, "--commit", "c2"], client=fake.client()) == 0
    assert len(writes(fake)) == sent


def test_rollback_of_one_field_keeps_drift_on_another(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, common = applied_web(tmp_path)
    asyncio.run(edit_web(fake, [TCP_443, ECHO]))
    _ = capsys.readouterr()
    udp = ["rollback", *common, "service-group", "web", "udp", "--commit", "c2"]
    assert main(udp, client=fake.client()) == 5
    out = capsys.readouterr().out
    assert out.startswith("build\n  1. update ServiceGroup web udp\n")
    assert f"{WEB_FILE} icmp (object)" in out
    assert asyncio.run(port_groups(fake)) == [("web", [TCP_443, UDP_53, ECHO])]


def test_apply_of_one_field_keeps_drift_on_another(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, common = applied_web(tmp_path)
    asyncio.run(edit_web(fake, [TCP_443, UDP_53, ECHO]))
    _ = (Path(common[0]) / WEB_FILE).write_text(WEB_TEXT.replace("443", "8443"))
    _ = capsys.readouterr()
    assert main(["apply", *common, "--commit", "c2"], client=fake.client()) == 5
    out = capsys.readouterr().out
    assert out.startswith("build\n  1. update ServiceGroup web tcp\n")
    assert f"{WEB_FILE} icmp (object)" in out
    tcp = {**TCP_443, "port_low": 8443, "port_high": 8443}
    assert asyncio.run(port_groups(fake)) == [("web", [tcp, UDP_53, ECHO])]
