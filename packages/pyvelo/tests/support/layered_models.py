"""Synthetic ``Layered`` models shaped like the firewall and QoS modules.

They are for the tests of the layer machinery.

``tests/support`` is on pytest's ``pythonpath`` and basedpyright's
``extraPaths``, so the tests import this as ``layered_models``. It imports
``pyvelo`` only.
"""

import uuid
from typing import Annotated

from pydantic import MISSING, Field
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.core import (
    Additive,
    Alias,
    Authority,
    Default,
    EdgeOnly,
    Inheritable,
    KeyField,
    Layered,
    NewItemId,
    ProfileOnly,
    ServerOwned,
    Unconverted,
    VcoModel,
    kind_default,
)
from pyvelo.core.layers import L
from pyvelo.engine.annotations import Flag, LayerFlag, Layering, Member, Presence

PRESENT = Layering("inheritable", Presence(null_inherits=True))


def profile_false_wins(profile_value: object) -> bool:
    """The firewall's authority rule.

    A profile that has the setting off turns it off for every edge.
    """
    return profile_value is False


class Settings(VcoModel):
    a: int = 1
    b: bool = False


class Flagged(VcoModel):
    override: bool = False
    value: int = 0


class Reset(VcoModel):
    override: bool = False
    affinity: list[str] = Field(default_factory=list)


class Rule(VcoModel):
    name: str
    action: str = "allow"
    rule_logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING


class Inheriting(VcoModel):
    name: str
    override: Annotated[bool, Layering("edge_only"), LayerFlag(shown=True)] = False
    id_: Annotated[uuid.UUID | MISSING, Alias("id"), NewItemId()] = MISSING
    note: str = ""


class Seg(Layered[L]):
    segment: SegmentMetadata
    rules: Annotated[Additive[list[Rule]], KeyField("name", alt="rule_logical_id")] = (
        kind_default(factory=list)
    )
    mapping: Annotated[
        Inheritable[Flagged],
        Layering("inheritable", Flag("override", presence_wins=True)),
        Default(factory=Flagged),
    ] = Field(default=...)
    legacy: Unconverted[int | None] = kind_default(None)


class Mod(Layered[L]):
    segments: Annotated[
        list[Seg[L]], KeyField("segment.name", alt="segment.segment_id")
    ] = Field(default_factory=list)
    enabled: Annotated[
        Inheritable[bool], PRESENT, Default(True), Authority(profile_false_wins)
    ] = Field(default=...)
    level: Annotated[Inheritable[int | None], PRESENT, Default(None)] = Field(
        default=...
    )
    settings: Annotated[Inheritable[Settings], PRESENT, Default(factory=Settings)] = (
        Field(default=...)
    )
    pair_a: Annotated[
        Inheritable[Settings],
        PRESENT,
        Member("pair", anchor=True),
        Default(factory=Settings),
    ] = Field(default=...)
    pair_b: Annotated[
        Inheritable[Settings], PRESENT, Member("pair"), Default(factory=Settings)
    ] = Field(default=...)
    pair_on: Annotated[Inheritable[bool], PRESENT, Member("pair"), Default(False)] = (
        Field(default=...)
    )
    affinity: Annotated[
        Inheritable[Reset],
        Layering(
            "inheritable",
            Flag("override", inherit_as={"override": False, "affinity": []}),
        ),
        Default(factory=Reset),
    ] = Field(default=...)
    edge_note: EdgeOnly[str] = kind_default("")
    profile_note: ProfileOnly[str] = kind_default("")
    legacy: Unconverted[list[int]] = kind_default(factory=list)


class Holder(VcoModel):
    items: Annotated[list[Inheriting], KeyField("name")] = Field(default_factory=list)


def mod_json(**keys: object) -> dict[str, object]:
    """A wire dict for ``Mod``: no segments, and *keys*.

    *keys* are wire keys, as the VCO writes them.
    """
    return {"segments": [], **keys}
