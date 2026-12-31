"""The request and result of ``license/getEnterpriseEdgeLicenses``."""

from typing import Annotated

from pydantic import MISSING, AwareDatetime, Field

from pyvelo.core import (
    Alias,
    OptionalEnterpriseId,
    VcoModel,
    VcoRequest,
    VcoTimestamp,
)


class GetEnterpriseEdgeLicenses(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    with_: Annotated[list[str] | MISSING, Alias("with")] = Field(
        default_factory=lambda: ["counts"]
    )


class LicenseDetails(VcoModel):
    regions: list[str] | None | MISSING = MISSING
    add_ons: list[str] | None | MISSING = MISSING


class GetEnterpriseEdgeLicensesResultItem(VcoModel):
    activated_edge_count: int | None | MISSING = MISSING
    active: int | None | MISSING = MISSING
    alias: str | None | MISSING = MISSING
    bandwidth_tier: str | None | MISSING = MISSING
    created: AwareDatetime | None | MISSING = MISSING
    detail: LicenseDetails | None | MISSING = MISSING
    edge_count: int | None | MISSING = MISSING
    edition: str | None | MISSING = MISSING
    end: VcoTimestamp | None | MISSING = MISSING
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    license_id: int | None | MISSING = MISSING
    modified: AwareDatetime | None | MISSING = MISSING
    name: str | None | MISSING = MISSING
    quota: str | None | MISSING = MISSING
    sku: str | None | MISSING = MISSING
    start: VcoTimestamp | None | MISSING = MISSING
    term_months: int | None | MISSING = MISSING
