from dataclasses import replace
from datetime import UTC, datetime, timedelta
from time import time
from typing import TYPE_CHECKING

import anyio
import anyio.lowlevel
from api_tokens import TOKEN
from compiler_publication import Scenario, scenario
from compiler_readings import TENANT
from pyvelo.client import VcoClient
from pyvelo.config.compiler.budget import Budget
from pyvelo.config.compiler.coverage import Need, ReadScope
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.journal import RecoveryEvidence, Resolution, TerminalReceipt
from pyvelo.config.compiler.ledger import Ledger
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.publish.contract import Answer
from pyvelo.config.compiler.publish.materialize import Prepared
from pyvelo.config.compiler.review import EvidenceSet, Grant, Review
from pyvelo.config.compiler.transport import send_once
from pyvelo.testing import make_transport

if TYPE_CHECKING:
    from collections.abc import Callable

    from fake_vco import FakeVco


class Port:
    def __init__(self, store: Ledger, case: Scenario) -> None:
        self.case: Scenario = case
        self.fake: FakeVco = case.reader.fake
        self.approvals: set[Resolution] = set()
        self.receipts: set[TerminalReceipt] = set()
        self.limit: int = 3
        self.before_send: Callable[[], None] | None = None
        self.after_send: Callable[[], None] | None = None
        self.now: float = time()
        self.budget: Budget = Budget(store, clock=lambda: self.now, sleep=self.delay)
        case.reader.client = VcoClient(
            TENANT.connection_key,
            TOKEN,
            transport=self.budget.wrap(
                TENANT.connection_key, make_transport(case.reader.answer)
            ),
            read_only=True,
            max_retries=0,
            max_requests_per_window=None,
        )
        self.writer: VcoClient = self.fake.client(
            transport=self.budget.wrap(TENANT.connection_key, make_transport(self.fake))
        )

    async def delay(self, seconds: float) -> None:
        self.now += seconds
        await anyio.lowlevel.checkpoint()

    async def read(
        self, needs: tuple[Need, ...], *, scope: ReadScope | None = None
    ) -> Reading:
        return replace(
            await observe(self.case.reader, needs, scope=scope),
            group_limits=tuple((e, self.limit) for e in self.case.edges),
        )

    def contract(self, graph: Graph) -> EvidenceSet:
        return self.case.plan.evidence.refresh(graph)

    @property
    def recovery(self) -> RecoveryEvidence:
        return RecoveryEvidence(frozenset(self.approvals), frozenset(self.receipts))

    async def send(self, prepared: Prepared) -> Answer:
        if self.before_send:
            self.before_send()
        answer = await send_once(self.writer, prepared, self.budget)
        if self.after_send:
            self.after_send()
        return answer


def approve(plan: Review) -> Grant:
    return Grant(
        "reviewer",
        TENANT,
        plan.digest,
        plan.approvals_required,
        datetime.now(UTC) + timedelta(hours=1),
    )


async def installed(store: Ledger, case: Scenario | None = None) -> tuple[Review, Port]:
    case = case or await scenario()
    lease = store.acquire(TENANT, 0, "setup", int(store.clock()) + 60)
    store.adopt(lease, case.baseline.bindings, case.baseline.previous)
    store.release(lease)
    assert store.snapshot(TENANT) == case.baseline
    return case.plan, Port(store, case)
