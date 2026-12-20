"""Operations for enterprise_user."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    API_TOKEN_ACCESS_READ,
    USER_ACCESS_READ,
    USER_STATUS_READ,
)
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.enterprise_user import (
    EnterpriseUserApiTokenItem,
    EnterpriseUserResult,
    EnterpriseUsersStatusResult,
    GetEnterpriseUser,
    GetEnterpriseUserApiTokens,
    GetEnterpriseUsersStatus,
)
from pyvelo.client.tags import (
    ADMIN,
)


@final
class EnterpriseUserGroup(Group):
    """The enterprise_user operations."""

    get_enterprise_user = Call(
        method="enterpriseUser/getEnterpriseUser",
        request=GetEnterpriseUser,
        attributes=USER_ACCESS_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseUserResult,
    )
    """Look up an enterprise user's username, email, role and role ID."""

    get_enterprise_user_api_tokens = ListCall(
        method="enterpriseUser/getApiTokens",
        request=GetEnterpriseUserApiTokens,
        attributes=API_TOKEN_ACCESS_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseUserApiTokenItem,
    )
    """List the enterprise user's API token names and lifetimes."""

    get_enterprise_users_status = Call(
        method="enterpriseUser/getEnterpriseUsersStatus",
        request=GetEnterpriseUsersStatus,
        attributes=USER_STATUS_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseUsersStatusResult,
    )
    """Check account status for each selected enterprise user."""
