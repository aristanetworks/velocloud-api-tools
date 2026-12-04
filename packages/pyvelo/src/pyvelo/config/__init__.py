"""Configuration: the pipeline and its state, and the name->ID resolvers.

``ConfigPipeline`` loads an edge's or a profile's configuration into a
``ConfigState``, applies documents and drafts to it, plans it and saves it.
"""

from pyvelo.client.enums.configuration import (
    ConfigurationModuleName,
    python_module_name,
)
from pyvelo.client.exceptions import (
    ConfigConflictError,
    DetachedObjectError,
    GroupOwnershipError,
    HubListError,
    VersionRequiredError,
)
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    PlanChanged,
    SaveResult,
    Sent,
    UnsentValues,
)
from pyvelo.core import MendingPatch, PatchError, PatchErrorKind, add, at, delete, move
from pyvelo.core.identity import (
    HubIdentity,
    HubServiceNotFoundError,
    NetworkServiceIdentity,
    ResolverNotLoadedError,
)
from pyvelo.core.response_check import PlannedChange, ServerChange
from pyvelo.engine.findings import Finding, PlanRefused
from pyvelo.engine.secrets import SecretProvider

from .pipeline import ConfigPipeline, StateDraft, build_default_pipeline
from .resolver import ResolutionError, ResolverContext, ResolverRegistry
from .state import ConfigState

__all__ = [
    "ConfigConflictError",
    "ConfigPipeline",
    "ConfigState",
    "ConfigurationModuleName",
    "ConfigurationPlan",
    "DetachedObjectError",
    "Finding",
    "GroupOwnershipError",
    "HubIdentity",
    "HubListError",
    "HubServiceNotFoundError",
    "MendingPatch",
    "ModuleTarget",
    "NetworkServiceIdentity",
    "PatchError",
    "PatchErrorKind",
    "PlanChanged",
    "PlanRefused",
    "PlannedChange",
    "ResolutionError",
    "ResolverContext",
    "ResolverNotLoadedError",
    "ResolverRegistry",
    "SaveResult",
    "SecretProvider",
    "Sent",
    "ServerChange",
    "StateDraft",
    "UnsentValues",
    "VersionRequiredError",
    "add",
    "at",
    "build_default_pipeline",
    "delete",
    "move",
    "python_module_name",
]
