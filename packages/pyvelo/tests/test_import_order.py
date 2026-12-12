import subprocess
import sys

import pytest


@pytest.mark.parametrize(
    "module",
    [
        "pyvelo.client.engine_save",
        "pyvelo.client.enterprise_reads",
        "pyvelo.config.pipeline",
        "pyvelo.config.state",
        "pyvelo.resolvers.registry",
    ],
)
def test_module_imports_first_in_a_fresh_interpreter(module: str) -> None:
    result = subprocess.run(  # noqa: S603 - args are fixed module names.
        [sys.executable, "-c", f"import {module}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
