"""Operations for enterprise_user."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.enterprise_user import (
    EnterpriseUserApiTokenItem,
    EnterpriseUserResult,
    EnterpriseUsersStatusResult,
    GetEnterpriseUser,
    GetEnterpriseUserApiTokens,
    GetEnterpriseUsersStatus,
)


@final
class EnterpriseUserGroup(Group):
    """The enterprise_user operations."""

    get_enterprise_user = Call(
        method="enterpriseUser/getEnterpriseUser",
        request=GetEnterpriseUser,
        attributes=read("access"),
        result=EnterpriseUserResult,
    )
    """Look up an enterprise user's username, email, role and role ID."""

    get_enterprise_user_api_tokens = ListCall(
        method="enterpriseUser/getApiTokens",
        request=GetEnterpriseUserApiTokens,
        attributes=read("access"),
        item=EnterpriseUserApiTokenItem,
    )
    """List the enterprise user's API token names and lifetimes."""

    get_enterprise_users_status = Call(
        method="enterpriseUser/getEnterpriseUsersStatus",
        request=GetEnterpriseUsersStatus,
        attributes=read("status"),
        result=EnterpriseUsersStatusResult,
    )
    """Check account status for each selected enterprise user."""
