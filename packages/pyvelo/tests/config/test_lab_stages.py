import json
import re

from lab_stages import (
    CHECK_STAGES,
    FIXTURES,
    STAGES,
    WRITE_CHECKS,
    entries,
    module_hashes,
    stage_json,
)
from pyvelo.core.json import Json

SECRET_KEY = re.compile(
    r"password|passphrase|secret|token|apikey|api_key|privatekey|private_key"
    r"|credential|activationkey|serialnumber",
    re.IGNORECASE,
)


def secret_values(value: Json) -> list[Json]:
    if isinstance(value, dict):
        return [
            found
            for key, item in value.items()
            for found in (
                [item]
                if key == "psk" or SECRET_KEY.search(key)
                else secret_values(item)
            )
        ]
    if isinstance(value, list):
        return [found for item in value for found in secret_values(item)]
    return []


def strings(value: Json) -> list[str]:
    if isinstance(value, dict):
        return [*value, *(found for item in value.values() for found in strings(item))]
    if isinstance(value, list):
        return [found for item in value for found in strings(item)]
    return [value] if isinstance(value, str) else []


def test_every_stage_resolves_its_modules() -> None:
    assert len(STAGES) == 35
    for stage in STAGES:
        for digest in module_hashes(stage):
            assert (FIXTURES / "modules" / f"{digest}.json").is_file()


def test_every_write_check_resolves_its_modules() -> None:
    assert len(CHECK_STAGES) == 29
    for stage in CHECK_STAGES:
        for digest in module_hashes(stage, WRITE_CHECKS):
            assert (WRITE_CHECKS / "modules" / f"{digest}.json").is_file()


def test_stages_hold_no_secret_values() -> None:
    files = [
        path
        for root in (FIXTURES, WRITE_CHECKS)
        for folder in ("modules", "stages", "rule_steps")
        for path in (root / folder).glob("*.json")
    ]
    found = [v for path in files for v in secret_values(json.loads(path.read_text()))]
    assert found
    assert all(value == "<redacted>" for value in found)
    texts = [s for path in files for s in strings(json.loads(path.read_text()))]
    assert [s for s in texts if "@" in s and s != "<redacted>"] == []


def test_last_stage_names_the_build() -> None:
    last = stage_json("31-network-service")
    assert set(entries(last, "profiles")) == {"ut1-hub", "ut1-spoke"}
    assert set(entries(last, "edges")) == {"ut1-hub-1", "ut1-spoke-1", "ut1-spoke-2"}
