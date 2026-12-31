"""The reads that tell an MSP's or an enterprise's credential from any other."""

from typing import Final, Literal, final

from pydantic import BaseModel

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client.endpoints import Call
from pyvelo.client.enums import UserType
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.enterprise_proxy import EnterpriseProxyGroup
from pyvelo.client.schemas.enterprise import GetEnterprise
from pyvelo.client.schemas.enterprise_proxy import GetEnterpriseProxy
from pyvelo.core import VcoModel

type OwnerType = Literal[UserType.MSP, UserType.ENTERPRISE]
"""The kinds of user that belong to an MSP or an enterprise."""


@final
class OwnerProbe[Req: VcoModel, Res: BaseModel]:
    """A read of the caller's own MSP or enterprise, refused to every other caller."""

    def __init__(
        self, user_type: OwnerType, call: Call[..., Req, Res], request: Req
    ) -> None:
        """The *request* of *call* that only a caller of *user_type* gets answered."""
        self.user_type: OwnerType = user_type
        self.call: Call[..., Req, Res] = call
        self.request: Req = request

    async def answered(self, client: VcoClientBaseProtocol) -> Res:
        """The answer to *client*, with no enterprise named in the request."""
        return await self.call.unscoped(client, self.request)


MSP_PROBE: Final = OwnerProbe(
    UserType.MSP, EnterpriseProxyGroup.get_enterprise_proxy, GetEnterpriseProxy()
)
ENTERPRISE_PROBE: Final = OwnerProbe(
    UserType.ENTERPRISE, EnterpriseGroup.get_enterprise, GetEnterprise()
)
OWNER_PROBES: Final = (MSP_PROBE, ENTERPRISE_PROBE)
"""In the order in which they are tried."""
