"""A mock VCO client over a ``ModuleStore``."""

import uuid

from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.client.vco_client import VcoClient

from manage_testing.jsonrpc import make_transport
from manage_testing.module_store import ModuleStore

_HOST = "vco.example.invalid"
_GLOBAL_SEGMENT_OBJECT_ID = 1
_GLOBAL_SEGMENT_LOGICAL_ID = uuid.UUID(int=0)


class MockVcoClient(VcoClient):
    """A client whose calls go through the real client code to ``store``.

    The store holds the global segment, as an object a ref row can point at.
    """

    store: ModuleStore

    def __init__(self) -> None:
        """A client over a new store."""
        self.store = ModuleStore()
        super().__init__(_HOST, "test-token", transport=make_transport(self.store))
        self.store.add_object(
            _GLOBAL_SEGMENT_OBJECT_ID,
            logical_id=str(_GLOBAL_SEGMENT_LOGICAL_ID),
            name="Global Segment",
            type_=NetworkSegmentType.REGULAR.value,
            object_="NETWORK_SEGMENT",
            data={"segmentId": 0},
        )
