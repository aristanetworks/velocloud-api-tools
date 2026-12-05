import importlib

import pytest

EXAMPLES = (
    "analytics_coverage",
    "analytics_overview",
    "analytics_report",
    "get_bgp_neighbors",
    "interface_status_csv",
    "run_arp_dump",
)


@pytest.mark.parametrize("name", EXAMPLES)
def test_example_imports(name: str) -> None:
    importlib.import_module(f"pyvelo_examples.{name}")
