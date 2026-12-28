"""One-off typed edits of objects that no configuration files manage."""

from pyvelo.manage.changes import Change
from pyvelo.manage.draft.draft import Applied, ApplyStoppedError, Draft, edit
from pyvelo.manage.draft.fields import DraftError
from pyvelo.manage.draft.groups import GroupUsers
from pyvelo.manage.draft.handles import (
    AddressGroupHandle,
    EdgeHandle,
    ProfileHandle,
    ServiceGroupHandle,
)
from pyvelo.manage.draft.planning import AddedDefaults, DraftPlan
from pyvelo.manage.draft.unreadable import RemovedRule, UnreadableRuleHandle

__all__ = [
    "AddedDefaults",
    "AddressGroupHandle",
    "Applied",
    "ApplyStoppedError",
    "Change",
    "Draft",
    "DraftError",
    "DraftPlan",
    "EdgeHandle",
    "GroupUsers",
    "ProfileHandle",
    "RemovedRule",
    "ServiceGroupHandle",
    "UnreadableRuleHandle",
    "edit",
]
