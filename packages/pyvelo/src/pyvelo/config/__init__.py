"""Configuration: the pipeline and its state, and the name->ID resolvers.

``ConfigPipeline`` loads an edge's or a profile's configuration into a
``ConfigState``, applies documents and drafts to it, plans it and saves it.
"""

from pyvelo.client.enums.configuration import (
    ConfigurationModuleName,
    python_module_name,
)
from pyvelo.client.exceptions import (
    BackhaulWithoutHubError,
    ComposedModuleError,
    ConfigConflictError,
    DanglingReferenceError,
    DetachedObjectError,
    FixedListError,
    GroupOwnershipError,
    HubListError,
    LossyFieldError,
    ModuleWriteError,
    RefsDroppedError,
    RefsNotLoadedError,
    SegmentSetError,
    VersionRequiredError,
    WriteNotAppliedError,
    WriteOutcomeUnknownError,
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

from .diff import (
    Added,
    Change,
    DiffResult,
    FieldChange,
    Modified,
    Removed,
    Unchanged,
    diff_intents,
)
from .errors import (
    ConfigInputError,
    IntentError,
    LayerNotSavedError,
    SaveStepError,
    SaveValidationError,
    UnknownRegistryEntryError,
)
from .pipeline import ConfigPipeline, StateDraft, build_default_pipeline
from .resolver import ResolutionError, ResolverContext, ResolverRegistry
from .state import ConfigState

__all__ = [
    "Added",
    "BackhaulWithoutHubError",
    "Change",
    "ComposedModuleError",
    "ConfigConflictError",
    "ConfigInputError",
    "ConfigPipeline",
    "ConfigState",
    "ConfigurationModuleName",
    "ConfigurationPlan",
    "DanglingReferenceError",
    "DetachedObjectError",
    "DiffResult",
    "FieldChange",
    "Finding",
    "FixedListError",
    "GroupOwnershipError",
    "HubIdentity",
    "HubListError",
    "HubServiceNotFoundError",
    "IntentError",
    "LayerNotSavedError",
    "LossyFieldError",
    "MendingPatch",
    "Modified",
    "ModuleTarget",
    "ModuleWriteError",
    "NetworkServiceIdentity",
    "PatchError",
    "PatchErrorKind",
    "PlanChanged",
    "PlanRefused",
    "PlannedChange",
    "RefsDroppedError",
    "RefsNotLoadedError",
    "Removed",
    "ResolutionError",
    "ResolverContext",
    "ResolverNotLoadedError",
    "ResolverRegistry",
    "SaveResult",
    "SaveStepError",
    "SaveValidationError",
    "SecretProvider",
    "SegmentSetError",
    "Sent",
    "ServerChange",
    "StateDraft",
    "Unchanged",
    "UnknownRegistryEntryError",
    "UnsentValues",
    "VersionRequiredError",
    "WriteNotAppliedError",
    "WriteOutcomeUnknownError",
    "add",
    "at",
    "build_default_pipeline",
    "delete",
    "diff_intents",
    "move",
    "python_module_name",
]
