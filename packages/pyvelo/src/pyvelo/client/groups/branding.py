"""Operations for branding."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.branding import (
    BrandingAssetBlobResult,
    BrandingAssetResult,
    GetBrandingAsset,
    GetBrandingAssetBlob,
)


@final
class BrandingGroup(Group):
    """The branding operations."""

    get_branding_asset = Call(
        method="branding/getBrandingAsset",
        request=GetBrandingAsset,
        attributes=OperationAttributes(
            entity="branding_asset",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        result=BrandingAssetResult,
    )
    """Get branding asset metadata for the VCO portal UI.

    Retrieves metadata for a specific branding asset used to customize the VeloCloud
    Orchestrator web portal appearance. Branding assets can be configured at
    operator, partner, or enterprise level to white-label the portal with custom
    logos, company names, support contact information, and terms of service. The
    returned metadata includes a blobId that can be used with
    get_branding_asset_blob to retrieve the actual asset content. Useful for reading
    current branding configuration and verifying white-label customization.

    Returns:
        Branding asset metadata including blobId, asset name, content type, and
        modification timestamp"""

    get_branding_asset_blob = Call(
        method="branding/getBrandingAssetBlob",
        request=GetBrandingAssetBlob,
        attributes=OperationAttributes(
            entity="branding_asset",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        result=BrandingAssetBlobResult,
    )
    """Get the actual content (blob) of a branding asset.

    Retrieves the binary content of a specific branding asset identified by asset
    name and blob ID. The blob ID is obtained from a prior call to
    get_branding_asset. For image assets (logos, favicons), this returns the image
    data. For text assets (terms of service, company name), this returns the text
    content. Useful for downloading branding assets for backup, migration, or
    display purposes.

    Returns:
        Branding asset content (binary data for images, text for string assets)"""
