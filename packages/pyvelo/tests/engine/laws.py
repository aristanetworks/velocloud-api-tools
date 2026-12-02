import json
import re
from collections import Counter
from collections.abc import Mapping

LAW = re.compile(r"^test_[a-z][0-9]+[a-z]?_")

COUNTS: Counter[str] = Counter()
_RUNNING: list[str] = []


def judged() -> None:
    if _RUNNING:
        COUNTS[_RUNNING[-1]] += 1


def start(name: str) -> None:
    _RUNNING.append(name)
    COUNTS[name] += 0


def finish() -> int:
    return COUNTS[_RUNNING.pop()]


def dumps(counts: Mapping[str, int]) -> str:
    return json.dumps(dict(counts))


def loads(text: str) -> Counter[str]:
    return Counter(json.loads(text))


def summary_line(counts: Mapping[str, int]) -> str:
    least = min(counts.values()) if counts else 0
    return (
        f"law counts: {len(counts)} laws judged {sum(counts.values())} cases, "
        f"the fewest {least} (see .pytest_cache/law-counts.json)"
    )
