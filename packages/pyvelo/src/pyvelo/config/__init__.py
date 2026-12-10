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
from pyvelo.config.providers import CommandProvider
from pyvelo.core.identity import (
    HubIdentity,
    HubServiceNotFoundError,
    NetworkServiceIdentity,
)
from pyvelo.engine.findings import Finding, PlanRefused
from pyvelo.engine.secrets import ChainProvider, HeldSecrets, SecretProvider
from pyvelo.resolvers import (
    ResolutionError,
    ResolverContext,
    ResolverNotLoadedError,
    ResolverRegistry,
)

from .pipeline import ConfigPipeline, StateDraft, build_default_pipeline
from .state import ConfigState

__all__ = [
    "ChainProvider",
    "CommandProvider",
    "ConfigConflictError",
    "ConfigPipeline",
    "ConfigState",
    "ConfigurationModuleName",
    "ConfigurationPlan",
    "Finding",
    "HeldSecrets",
    "HubIdentity",
    "HubListError",
    "HubServiceNotFoundError",
    "ModuleTarget",
    "NetworkServiceIdentity",
    "PlanChanged",
    "PlanRefused",
    "ResolutionError",
    "ResolverContext",
    "ResolverNotLoadedError",
    "ResolverRegistry",
    "SaveResult",
    "SecretProvider",
    "Sent",
    "StateDraft",
    "UnsentValues",
    "VersionRequiredError",
    "build_default_pipeline",
    "python_module_name",
]
