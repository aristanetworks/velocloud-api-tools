from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Final

from compiler_readings import TENANT
from pyvelo.config.compiler.compose import Intent, Workspace
from pyvelo.config.compiler.coverage import Coverage, Need
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.issues import Origin
from pyvelo.config.compiler.queries import inventory_needs

ORIGIN: Final = Origin(PurePosixPath("parts.yaml"), 1, 1, 1, (), "main")
EMPTY: Final = Intent(
    Workspace("test", TENANT.connection_key, "<selector>", (), ORIGIN),
    "revision",
    (),
    (),
    (),
    (),
)


def covered(*extra: Need) -> Graph:
    needs = (*inventory_needs(TENANT), *extra)
    now = datetime(2026, 1, 1, tzinfo=UTC)
    reads = tuple(Coverage(n, now, now, "1", "full", exhausted=True) for n in needs)
    return Graph(TENANT, 1, {}, (), {}, reads, {}, (), {}, needs, ())
