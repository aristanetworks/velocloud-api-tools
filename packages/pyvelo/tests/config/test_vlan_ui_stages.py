import os
from pathlib import Path
from typing import Final

from lab_stages import LAB, snapshot
from pyvelo.config.read import read_snapshot, render_observations

VLAN_UI: Final = LAB / "runs" / "vlan-ui"
STAGES: Final = tuple(sorted(p.stem for p in (VLAN_UI / "stages").glob("*.json")))
GOLDEN: Final = Path(__file__).parent / "lab_reads" / "vlan-ui.txt"


def _vlan_lines(stage: str) -> list[str]:
    text = render_observations(read_snapshot(snapshot(stage, VLAN_UI)))
    return [
        line
        for line in text.splitlines()
        if not line.startswith(" ") or line.lstrip(" ?").startswith("vlans")
    ]


def test_vlan_ui_stage_reads_match_the_golden() -> None:
    text = "".join(
        f"## {stage}\n" + "".join(f"{line}\n" for line in _vlan_lines(stage))
        for stage in STAGES
    )
    if os.environ.get("PYVELO_UPDATE_GOLDENS") == "1":
        _ = GOLDEN.write_text(text)
    assert GOLDEN.read_text() == text
