from typing import Final
from uuid import UUID

import httpx2
from api_tokens import TOKEN
from fake_vco import FakeVco
from lab_stages import SPOKE_EDGES_STAGE
from lab_vco import ENTERPRISE
from pyvelo.client import VcoClient
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.compiler.envelopes import Capabilities
from pyvelo.config.compiler.keys import Tenant
from pyvelo.config.compiler.observe import ClientReader
from pyvelo.core.json import Json, is_dict
from pyvelo.testing import make_transport

TENANT: Final = Tenant("fixture", 1, UUID(int=1))
CONTRACT: Final = Capabilities(
    "7.0.1.2",
    frozenset(
        {
            "profiles",
            "edges",
            "segments",
            "address_groups",
            "service_groups",
            "modules",
            "stacks",
            "services",
        }
    ),
    omitted_refs_empty=True,
    optional_edge_qos=True,
)


class RecordedReader(ClientReader):
    def __init__(
        self,
        *,
        contract: Capabilities = CONTRACT,
        stage: str | None = SPOKE_EDGES_STAGE,
    ) -> None:
        self.fake: FakeVco = FakeVco(stage, release=CONTRACT.release)
        template = self.fake.store.object_store.template
        assert template is not None
        del self.fake.store.configurations[template]
        client = VcoClient(
            TENANT.connection_key,
            TOKEN,
            transport=make_transport(self.answer),
            read_only=True,
            max_retries=0,
        )
        super().__init__(client, TENANT, ENTERPRISE, contract)

    def answer(self, request: httpx2.Request) -> httpx2.Response:
        answer = self.fake(request)
        body: Json = answer.json()
        if (
            self.fake.calls[-1][0] == "enterprise/getEnterprise"
            and is_dict(body)
            and is_dict(result := body.get("result"))
        ):
            result["logicalId"] = str(TENANT.logical_id)
            return httpx2.Response(200, json=body)
        return answer


def consistent_reader() -> RecordedReader:
    reader = RecordedReader()
    store = reader.fake.store
    (segment,) = (
        row for row in store.objects.values() if row["object"] == "NETWORK_SEGMENT"
    )
    for module in store.rows.values():
        if (
            module["name"] == "firewall"
            and module["configurationId"] in store.configurations
        ):
            for entry in rows_at(module, "data", "segments"):
                as_object(entry["segment"])["segmentLogicalId"] = segment["logicalId"]
    return reader
