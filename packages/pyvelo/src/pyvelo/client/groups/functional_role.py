"""Operations for functional_role."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import ROLE_ACCESS_READ
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.functional_role import (
    FunctionalRoleResult,
    GetFunctionalRoleByEnterprise,
    GetFunctionalRoleByEnterpriseProxy,
    GetFunctionalRoleByOperator,
)


@final
class FunctionalRoleGroup(Group):
    """The functional_role operations."""

    get_functional_role_by_enterprise = Call(
        method="functionalRole/getFunctionalRoleByEnterprise",
        request=GetFunctionalRoleByEnterprise,
        attributes=ROLE_ACCESS_READ,
        result=FunctionalRoleResult,
    )
    """List enterprise functional roles and their associated privileges."""

    get_functional_role_by_enterprise_proxy = Call(
        method="functionalRole/getFunctionalRoleByEnterpriseProxy",
        request=GetFunctionalRoleByEnterpriseProxy,
        attributes=ROLE_ACCESS_READ,
        result=FunctionalRoleResult,
    )
    """List partner functional roles and their associated privileges."""

    get_functional_role_by_operator = Call(
        method="functionalRole/getFunctionalRoleByOperator",
        request=GetFunctionalRoleByOperator,
        attributes=ROLE_ACCESS_READ,
        result=FunctionalRoleResult,
    )
    """List operator functional roles and their associated privileges."""
