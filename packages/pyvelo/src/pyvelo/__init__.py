"""pyvelo: async VeloCloud Orchestrator (VCO) SDK.

The canonical entry points are re-exported here for convenience:

- :class:`VcoClient` and :class:`VcoClientProtocol` for API access, and
  :func:`get_vco_credentials` for reading ``VCO_HOST`` / ``VCO_TOKEN``.
- :class:`VcoModel` plus the field markers and identity types from
  :mod:`pyvelo.core` for building/extending request and response schemas.
- The resolver framework (:class:`Resolver`, :class:`BaseResolver`,
  :class:`ResolverRegistry`, :class:`ResolverContext`,
  :class:`ResolutionError`) and concrete resolvers under
  :mod:`pyvelo.resolvers` for translating object names to IDs.

The configuration pipeline and its state (:class:`ConfigPipeline`,
:class:`ConfigState`) are in :mod:`pyvelo.config`.
"""

from pyvelo.client import (
    ConfigConflictError,
    HubListError,
    LayerUnknownError,
    VcoApiError,
    VcoAuth,
    VcoClient,
    VcoClientProtocol,
    VcoCredentialsError,
    VcoEmptyResultError,
    VcoError,
    VcoHttpError,
    VcoOperationError,
    VcoRateLimitError,
    VcoReadOnlyError,
    VcoWebSocketConnectionError,
    VcoWebSocketDisconnectedError,
    VcoWebSocketError,
    VcoWebSocketTimeoutError,
    VcoWebSocketValidationError,
    VersionRequiredError,
    get_vco_credentials,
)
from pyvelo.core import VcoModel
from pyvelo.resolvers.address_group import AddressGroupResolver
from pyvelo.resolvers.application import ApplicationResolver
from pyvelo.resolvers.base import (
    BaseResolver,
    ResolutionError,
    Resolver,
    ResolverContext,
    ResolverRegistry,
)
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.resolvers.license import LicenseResolver
from pyvelo.resolvers.link import LinkResolver
from pyvelo.resolvers.profile import ProfileResolver
from pyvelo.resolvers.security_object import (
    IdpsResolver,
    MaliciousIpFilteringResolver,
    SecurityServiceGroupResolver,
    UrlCategoryFilteringResolver,
    UrlReputationFilteringResolver,
)
from pyvelo.resolvers.segment import SegmentResolver
from pyvelo.resolvers.service_group import ServiceGroupResolver

__all__ = [
    # Concrete resolvers
    "AddressGroupResolver",
    "ApplicationResolver",
    # Resolver framework
    "BaseResolver",
    "ConfigConflictError",
    "EdgeResolver",
    "HubListError",
    "IdpsResolver",
    "LayerUnknownError",
    "LicenseResolver",
    "LinkResolver",
    "MaliciousIpFilteringResolver",
    "ProfileResolver",
    "ResolutionError",
    "Resolver",
    "ResolverContext",
    "ResolverRegistry",
    "SecurityServiceGroupResolver",
    "SegmentResolver",
    "ServiceGroupResolver",
    "UrlCategoryFilteringResolver",
    "UrlReputationFilteringResolver",
    # Client
    "VcoApiError",
    "VcoAuth",
    "VcoClient",
    "VcoClientProtocol",
    "VcoCredentialsError",
    "VcoEmptyResultError",
    "VcoError",
    "VcoHttpError",
    # Models
    "VcoModel",
    "VcoOperationError",
    "VcoRateLimitError",
    "VcoReadOnlyError",
    "VcoWebSocketConnectionError",
    "VcoWebSocketDisconnectedError",
    "VcoWebSocketError",
    "VcoWebSocketTimeoutError",
    "VcoWebSocketValidationError",
    "VersionRequiredError",
    "get_vco_credentials",
]
