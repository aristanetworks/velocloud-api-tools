from dataclasses import dataclass, replace
from typing import Final

from compiler_examples import limited, load_reading, positioned
from compiler_readings import CONTRACT, TENANT, RecordedReader, consistent_reader
from pyvelo.config.compiler.actions import Limits, Witness
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.dag import Dag, to_dag
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.solve import solve

CAPS: Final = replace(
    CONTRACT, variants=frozenset({"allocate_group", "edit_group", "publish_firewall"})
)


@dataclass(frozen=True)
class Scenario:
    reader: RecordedReader
    baseline: Baseline
    dag: Dag

    async def read(self) -> Reading:
        return await observe(self.reader, inventory_needs(TENANT))


async def scenario() -> Scenario:
    example = await load_reading()
    graph = limited(example, 3)
    changes = reconcile(positioned(), graph, example.base)
    solution = solve(ground(changes, graph, CAPS), Limits())
    assert isinstance(solution, Witness)
    reader = consistent_reader()
    reader.capabilities = CAPS
    return Scenario(reader, example.base, to_dag(solution))
