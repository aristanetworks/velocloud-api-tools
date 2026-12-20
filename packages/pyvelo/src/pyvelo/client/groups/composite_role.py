"""Operations for composite_role."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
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
        attributes=OperationAttributes(
            entity="role", kind="access", effect="read", topics=frozenset({"access"})
        ),
        result=CompositeRoleResult,
    )
    """Get all composite roles defined for an enterprise.

    Returns all composite roles defined with the specified enterprise context.
    Composite roles are custom role definitions that combine multiple fine-grained
    privileges into a single assignable role. They extend the built-in role system
    (Admin, Read-Only, etc.) with enterprise-specific role definitions that can
    precisely control access to features like edge management, configuration,
    monitoring, and alerting. Useful for auditing custom role definitions and
    understanding the enterprise's RBAC configuration.

    Returns:
        Array of composite role objects with role name, description, user type,
        and associated privileges"""

    get_composite_role_by_enterprise_proxy = Call(
        method="compositeRole/getCompositeRoleByEnterpriseProxy",
        request=GetCompositeRoleByEnterpriseProxy,
        attributes=OperationAttributes(
            entity="role", kind="access", effect="read", topics=frozenset({"access"})
        ),
        result=CompositeRoleResult,
    )
    """Get all composite roles defined for a partner (MSP).

    Returns all composite roles defined within the specified partner context.
    Composite roles for partners control what partner admin users can do across
    their managed enterprises, such as provisioning new customers, managing edge
    configurations, or viewing monitoring data. Useful for auditing partner-level
    RBAC configuration and understanding custom role definitions.

    Returns:
        Array of composite role objects with role name, description, user type,
        and associated privileges"""

    get_composite_role_by_operator = Call(
        method="compositeRole/getCompositeRoleByOperator",
        request=GetCompositeRoleByOperator,
        attributes=OperationAttributes(
            entity="role", kind="access", effect="read", topics=frozenset({"access"})
        ),
        result=CompositeRoleResult,
    )
    """Get all composite roles defined for an operator (network).

    Returns all composite roles defined within the specified operator/network
    context. Operator-level composite roles control what operator admin users can do
    across the entire VCO, including managing partners, enterprises, gateways, and
    system-level settings. Useful for auditing operator-level RBAC configuration and
    understanding custom administrative role definitions.

    Returns:
        Array of composite role objects with role name, description, user type,
        and associated privileges"""
