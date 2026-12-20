"""Operations for functional_role."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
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
        attributes=OperationAttributes(
            entity="role", kind="access", effect="read", topics=frozenset({"access"})
        ),
        result=FunctionalRoleResult,
    )
    """Get all functional roles defined for an enterprise.

    Returns all functional roles defined with the specified enterprise context.
    Functional roles represent predefined permission sets that map to specific
    operational functions (e.g., network monitoring, configuration management,
    security administration). Unlike composite roles which are custom-defined,
    functional roles provide a standardized set of permission groupings. Useful for
    understanding the available role assignments for enterprise users and reviewing
    RBAC options.

    Returns:
        Array of functional role objects with role name, description, user type,
        and associated privilege set"""

    get_functional_role_by_enterprise_proxy = Call(
        method="functionalRole/getFunctionalRoleByEnterpriseProxy",
        request=GetFunctionalRoleByEnterpriseProxy,
        attributes=OperationAttributes(
            entity="role", kind="access", effect="read", topics=frozenset({"access"})
        ),
        result=FunctionalRoleResult,
    )
    """Get all functional roles defined for a partner (MSP).

    Returns all functional roles available within the specified partner context.
    These roles define standardized permission sets for partner admin users who
    manage customer enterprises. Useful for understanding the available role
    assignments for partner users and reviewing RBAC options at the MSP level.

    Returns:
        Array of functional role objects with role name, description, user type,
        and associated privilege set"""

    get_functional_role_by_operator = Call(
        method="functionalRole/getFunctionalRoleByOperator",
        request=GetFunctionalRoleByOperator,
        attributes=OperationAttributes(
            entity="role", kind="access", effect="read", topics=frozenset({"access"})
        ),
        result=FunctionalRoleResult,
    )
    """Get all functional roles defined for an operator (network).

    Returns all functional roles available within the specified operator/network
    context. Operator-level functional roles define standardized permission sets for
    VCO operator admin users who manage the entire orchestrator platform, including
    partners, enterprises, and gateways. Useful for understanding the available role
    assignments for operator users and reviewing RBAC options at the platform level.

    Returns:
        Array of functional role objects with role name, description, user type,
        and associated privilege set"""
