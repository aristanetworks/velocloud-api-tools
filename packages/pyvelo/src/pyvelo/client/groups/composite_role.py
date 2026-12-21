"""Operations for composite_role."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.composite_role import (
    CompositeRoleResult,
    GetCompositeRoleByEnterprise,
    GetCompositeRoleByEnterpriseProxy,
    GetCompositeRoleByOperator,
)


@final
class CompositeRoleGroup(Group):
    """The composite_role operations."""

    get_composite_role_by_enterprise = Call(
        method="compositeRole/getCompositeRoleByEnterprise",
        request=GetCompositeRoleByEnterprise,
        attributes=read("access"),
        result=CompositeRoleResult,
    )
    """List enterprise composite roles with their descriptions, user types and
    privileges.
    """

    get_composite_role_by_enterprise_proxy = Call(
        method="compositeRole/getCompositeRoleByEnterpriseProxy",
        request=GetCompositeRoleByEnterpriseProxy,
        attributes=read("access"),
        result=CompositeRoleResult,
    )
    """List partner composite roles with their descriptions, user types and
    privileges.
    """

    get_composite_role_by_operator = Call(
        method="compositeRole/getCompositeRoleByOperator",
        request=GetCompositeRoleByOperator,
        attributes=read("access"),
        result=CompositeRoleResult,
    )
    """List operator composite roles with their descriptions, user types and
    privileges.
    """
