"""Operations for branding."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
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
        attributes=read("configuration"),
        result=BrandingAssetResult,
    )
    """Look up a branding asset's name, content type and blob ID. Use the ID to fetch
    the content with get_branding_asset_blob.
    """

    get_branding_asset_blob = Call(
        method="branding/getBrandingAssetBlob",
        request=GetBrandingAssetBlob,
        attributes=read("configuration"),
        result=BrandingAssetBlobResult,
    )
    """Fetch the content of a branding asset by blob ID. Images contain binary data and
    text assets contain text.
    """
