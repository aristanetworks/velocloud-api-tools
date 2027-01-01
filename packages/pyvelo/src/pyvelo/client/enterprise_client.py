"""The client of one enterprise, which sends through the client it was made from."""

from typing import Never, final, override

from pyvelo.client.enums import UserType
from pyvelo.client.exceptions import NotForOneEnterpriseError
from pyvelo.client.protocol import VcoClientProtocol, group_types


@final
class EnterpriseClient(VcoClientProtocol):
    """The operation groups for one enterprise, made by ``VcoClient.for_enterprise``.

    Each request is sent for this enterprise only, through the whole client: its
    connection, rate limit, retries, hooks and read-only guard. It works while the
    whole client is open. A request that names another enterprise raises
    ``OtherEnterpriseNamedError``, and what is not for one enterprise raises
    ``NotForOneEnterpriseError``.
    """

    def __init__(self, whole: VcoClientProtocol, enterprise_id: int) -> None:
        """A client of the enterprise *enterprise_id* that sends through *whole*."""
        if type(enterprise_id) is not int:
            raise TypeError(
                "An enterprise is given by its ID or its EnterpriseIdentity, "
                f"not by {enterprise_id!r}"
            )
        self._whole: VcoClientProtocol = whole
        self._own_enterprise: int = enterprise_id
        self._vco_fqdn = whole._vco_fqdn
        self._token = whole._token
        self._verify_ssl = whole._verify_ssl
        self._read_only = whole._read_only
        for name, group in group_types():
            setattr(self, name, group(whole, enterprise_id=enterprise_id))

    @property
    def whole(self) -> VcoClientProtocol:
        """The client this one sends through."""
        return self._whole

    @property
    @override
    def own_enterprise(self) -> int:
        """The ID of the enterprise this client is for."""
        return self._own_enterprise

    @property
    @override
    def read_only(self) -> bool:
        """True when the whole client refuses every method that can change VCO state."""
        return self._whole.read_only

    @property
    @override
    def vco_fingerprint(self) -> str:
        """The fingerprint of the whole client's VCO."""
        return self._whole.vco_fingerprint

    @override
    async def determine_user_type(self) -> UserType:
        """The type of user the whole client's token belongs to."""
        return await self._whole.determine_user_type()

    @override
    async def __aenter__(self) -> Never:
        """Refuse to open: only the whole client has a connection."""
        self._new_http_client()

    @override
    def _new_http_client(self) -> Never:
        raise TypeError(
            "The client of one enterprise cannot be opened. Open the VcoClient it was "
            "made from: `async with VcoClient(host, token) as client:`, then use "
            "client.for_enterprise(...) inside the block."
        )

    @override
    def portal(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: it sends any method."""
        raise NotForOneEnterpriseError("portal")

    @override
    def portal_list(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: it sends any method."""
        raise NotForOneEnterpriseError("portal_list")

    @override
    def portal_paginated(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: it sends any method."""
        raise NotForOneEnterpriseError("portal_paginated")

    @override
    def paged(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: it sends any method."""
        raise NotForOneEnterpriseError("paged")

    @override
    def search(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: it names its enterprise itself."""
        raise NotForOneEnterpriseError("search")

    @override
    def execute_vco_api(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: it sends any method."""
        raise NotForOneEnterpriseError("execute_vco_api")

    @override
    def websocket(self) -> Never:
        """Refused: every enterprise's callers share the connection."""
        raise NotForOneEnterpriseError("websocket")

    @override
    def close_websocket(self) -> Never:
        """Refused: every enterprise's callers share the connection."""
        raise NotForOneEnterpriseError("close_websocket")

    @override
    def on_exchange(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: the hook would see every enterprise's requests."""
        raise NotForOneEnterpriseError("on_exchange")

    @override
    def enable_dump(self, *_args: object, **_kwargs: object) -> Never:
        """Refused: the files would hold every enterprise's requests."""
        raise NotForOneEnterpriseError("enable_dump")
