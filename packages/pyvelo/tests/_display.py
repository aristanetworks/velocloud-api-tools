import json
import os
from pathlib import Path

from pyvelo.frames.frame import Frame

GOLDEN_PATH = Path(__file__).parent / "data" / "display_names.json"


def _golden() -> dict[str, list[list[str]]]:
    if not GOLDEN_PATH.exists():
        return {}
    return json.loads(GOLDEN_PATH.read_text())


def display_names(frame: Frame) -> list[list[str]]:
    assert frame.meta is not None
    names: list[list[str]] = []
    for column in frame.meta.columns:
        assert column.display is not None, column.name
        assert column.display.name, column.name
        names.append([column.name, column.display.name])
    shown = [name for _, name in names]
    assert len(set(shown)) == len(shown), shown
    return names


def check_golden(method: str, frame: Frame) -> None:
    names = display_names(frame)
    if os.environ.get("PYVELO_WRITE_GOLDEN") == "1":
        golden = _golden() | {method: names}
        _ = GOLDEN_PATH.write_text(json.dumps(golden, indent=1, sort_keys=True) + "\n")
        return
    assert names == _golden()[method]
