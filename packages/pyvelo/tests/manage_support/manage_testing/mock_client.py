"""A mock VCO client over a ``ModuleStore``."""

import uuid

from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.client.groups.configuration import ConfigurationGroup
from pyvelo.client.schemas.configuration import DeleteConfigurationModule
from pyvelo.client.vco_client import VcoClient
from pyvelo.core import RowsModifiedConfirmation
from pyvelo.testing.operations import answer

from manage_testing.jsonrpc import make_transport
from manage_testing.module_store import ModuleStore

_HOST = "vco.example.invalid"
_GLOBAL_SEGMENT_OBJECT_ID = 1
_GLOBAL_SEGMENT_LOGICAL_ID = uuid.UUID(int=0)


class MockVcoClient(VcoClient):
    """A client whose calls go through the real client code to ``store``.

    The store holds the global segment, as an object a ref row can point at.
    Module deletes are also recorded in ``calls`` and ``delete_requests``.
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
        self.calls: list[tuple[str, object]] = []
        self.delete_requests: list[DeleteConfigurationModule] = []
        self._configuration_calls: ConfigurationGroup = ConfigurationGroup(self)
        answer(self.configuration, ConfigurationGroup.delete_configuration_module)(
            self._delete_configuration_module
        )

    async def _delete_configuration_module(
        self, request: DeleteConfigurationModule
    ) -> RowsModifiedConfirmation:
        self.calls.append(("delete_configuration_module", request))
        self.delete_requests.append(request)
        return await self._configuration_calls.delete_configuration_module.send(request)
