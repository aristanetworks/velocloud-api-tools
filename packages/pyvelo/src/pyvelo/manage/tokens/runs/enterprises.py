"""Finding an enterprise by its name, and whether a token may read it."""

from collections.abc import Iterable
from typing import Annotated, Final, Literal, NamedTuple

from pydantic import BaseModel, RootModel

from pyvelo.client.endpoints import Call, ListCall
from pyvelo.client.exceptions import VcoOperationError, is_access_refusal
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.enterprise_proxy import EnterpriseProxyGroup
from pyvelo.client.groups.network import NetworkGroup
from pyvelo.client.schemas.enterprise_proxy import GetEnterpriseProxyEnterprises
from pyvelo.client.schemas.network import GetNetworkEnterprises
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.core import Alias, VcoModel
from pyvelo.core.json import Json
from pyvelo.manage.tokens.vco.calls import Sender


class ListedEnterprise(NamedTuple):
    """An enterprise as an operator's or an MSP's list has it."""

    enterprise_id: int
    name: str


class _Row(VcoModel):
    """What both lists tell of an enterprise."""

    id_: Annotated[int, Alias("id")]
    name: str | None = None


def _sent_as_one[Req: VcoModel, Item: BaseModel, Row](
    rows: ListCall[..., Req, Item], answer: type[RootModel[list[Row]]]
) -> Call[..., Req, RootModel[list[Row]]]:
    """*rows* as a call that a `Sender` takes, with the whole list as its answer."""
    return Call(
        method=rows.method,
        request=rows.request,
        attributes=rows.attributes,
        adjust=rows.adjust,
        result=answer,
    )


_OPERATOR_LIST: Final = _sent_as_one(
    NetworkGroup.get_network_enterprises, RootModel[list[_Row]]
)
_MSP_LIST: Final = _sent_as_one(
    EnterpriseProxyGroup.get_enterprise_proxy_enterprises, RootModel[list[_Row]]
)
_PROFILES: Final = _sent_as_one(
    EnterpriseGroup.get_enterprise_configurations, RootModel[list[Json]]
)
"""Its rows are not looked into: that they came says what is asked."""


async def listed_enterprises(
    sender: Sender, level: Literal["operator", "msp"]
) -> list[ListedEnterprise]:
    """The enterprises of the VCO for an operator, or an MSP's own.

    Raises what `Sender.send` raises.
    """
    answer = (
        await sender.send(_OPERATOR_LIST, GetNetworkEnterprises())
        if level == "operator"
        else await sender.send(_MSP_LIST, GetEnterpriseProxyEnterprises())
    )
    return [
        ListedEnterprise(row.id_, row.name)
        for row in answer.root
        if row.name is not None
    ]


def enterprise_named(
    rows: Iterable[ListedEnterprise], name: str
) -> ListedEnterprise | None:
    """The one of *rows* with exactly this *name*, which a VCO gives only once."""
    return next((row for row in rows if row.name == name), None)


async def can_read(sender: Sender, enterprise_id: int) -> bool:
    """Whether the VCO lets *sender* read the profiles of the enterprise.

    Raises what `Sender.send` raises, but for a refusal of access.
    """
    request = GetEnterpriseConfigurations(enterprise_id=enterprise_id)
    try:
        _ = await sender.send(_PROFILES, request)
    except VcoOperationError as error:
        if is_access_refusal(error):
            return False
        raise
    return True
