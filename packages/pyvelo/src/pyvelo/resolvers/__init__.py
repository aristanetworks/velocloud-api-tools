"""Resolvers: an entity's identity found by its name or any of its IDs."""

from pyvelo.core.identity import ResolverNotLoadedError
from pyvelo.resolvers.address_group import AddressGroupResolver
from pyvelo.resolvers.application import ApplicationResolver
from pyvelo.resolvers.base import (
    BaseResolver,
    ResolutionError,
    Resolver,
    ResolverContext,
    ResolverRegistry,
    resolve_name,
)
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.resolvers.enterprise import EnterpriseResolver, enterprise_logical_id
from pyvelo.resolvers.hub import HubResolver
from pyvelo.resolvers.license import LicenseResolver
from pyvelo.resolvers.link import LinkResolver
from pyvelo.resolvers.network_service import NetworkServiceResolver
from pyvelo.resolvers.profile import ProfileResolver
from pyvelo.resolvers.segment import SegmentResolver
from pyvelo.resolvers.service_group import ServiceGroupResolver

__all__ = [
    "AddressGroupResolver",
    "ApplicationResolver",
    "BaseResolver",
    "EdgeResolver",
    "EnterpriseResolver",
    "HubResolver",
    "LicenseResolver",
    "LinkResolver",
    "NetworkServiceResolver",
    "ProfileResolver",
    "ResolutionError",
    "Resolver",
    "ResolverContext",
    "ResolverNotLoadedError",
    "ResolverRegistry",
    "SegmentResolver",
    "ServiceGroupResolver",
    "enterprise_logical_id",
    "resolve_name",
]
