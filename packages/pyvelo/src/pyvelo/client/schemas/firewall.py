"""Requests and results of the ``firewall/`` methods: rules, IP and URL categories."""

import uuid
from typing import Annotated, Self

from pydantic import MISSING, RootModel, model_validator

from pyvelo.core import (
    Alias,
    OptionalEnterpriseId,
    VcoModel,
    VcoRequest,
    VcoTimestamp,
)
from pyvelo.core.fields import Resolvable
from pyvelo.core.identity import EdgeIdentity, SegmentIdentity

__all__ = [
    "GetEnterpriseFirewallRules",
    "GetEnterpriseFirewallRulesResult",
    "GetMaliciousIpCategories",
    "GetMaliciousIpCategoriesResult",
    "GetUrlFilteringCategories",
    "GetUrlFilteringCategoriesResult",
]


class GetEnterpriseFirewallRules(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    rule_logical_ids: list[str] | MISSING = MISSING
    rule_names: list[str] | MISSING = MISSING

    @model_validator(mode="after")
    def _require_ids_or_names(self) -> Self:
        if self.rule_logical_ids is MISSING and self.rule_names is MISSING:
            raise ValueError(
                "At least one of rule_logical_ids or rule_names is required"
            )
        return self


class FirewallRuleEntry(VcoModel):
    """A single enterprise firewall rule."""

    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    deactivated: VcoTimestamp | None | MISSING = MISSING
    logical_id: str | None | MISSING = MISSING
    type_: Annotated[str | None | MISSING, Alias("type")] = MISSING
    name: str | None | MISSING = MISSING
    data: str | None | MISSING = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | None | MISSING, Resolvable(EdgeIdentity, lambda i: i.logical_id)
    ] = MISSING
    enterprise_id: int | None | MISSING = MISSING
    segment_object_id: Annotated[
        int | None | MISSING, Resolvable(SegmentIdentity, lambda i: i.object_id)
    ] = MISSING
    segment_name: str | None | MISSING = MISSING


class GetEnterpriseFirewallRulesResult(VcoModel):
    """Enterprise firewall rules retrieved by logical ID or name."""

    rules: list[FirewallRuleEntry] | None | MISSING = MISSING


class GetMaliciousIpCategories(VcoRequest):
    pass


GetMaliciousIpCategoriesResult = RootModel[dict[str, int]]


class GetUrlFilteringCategories(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING


class GetUrlFilteringCategoriesResultItem(VcoModel):
    category_id: Annotated[int, Alias("catid")]
    category_name: Annotated[str, Alias("catname")]
    category_group: Annotated[str, Alias("catgroup")]


GetUrlFilteringCategoriesResult = RootModel[
    dict[int, GetUrlFilteringCategoriesResultItem]
]
