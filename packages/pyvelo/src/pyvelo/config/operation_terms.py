"""Values in an operation's record: its phase, what a create leaves, its check."""

from typing import Literal

type Phase = Literal["build", "remove"]
type Created = Literal["empty", "record", "whole"]
type VerifiedBy = Literal["created", "deleted", "written", "shown", "unread"]
