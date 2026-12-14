"""The replies of the REST search API, ``/api/search/v1/``.

A search reply comes in one of two forms:
- a **hit reply**: rows of ``{_index, _id, _score, _source, sort}``;
- a **row reply**: rows of ``{_source}``, with ``maxLimit`` in its ``metaData``.
"""

from typing import Any, Literal

from pydantic import Field

from pyvelo.core import VcoModel

__all__ = ["SearchMeta", "SearchReply"]


class SearchMeta(VcoModel):
    limit: int | None = None
    """The page size the VCO used."""
    more: bool = False
    """True when rows remain past this page; False when the reply omits it."""
    max_limit: int | None = None
    """The largest page size a row reply allows; absent on hit replies."""


class SearchReply(VcoModel):
    count: int
    """The number of rows that match, across every page."""
    data: list[dict[str, Any]] = Field(default_factory=list)
    """The page's rows; empty when the page starts past the VCO's result window."""
    meta_data: SearchMeta = Field(default_factory=SearchMeta)

    @property
    def form(self) -> Literal["hit", "row"]:
        """``"row"`` for a row reply, ``"hit"`` for a hit reply."""
        if self.meta_data.max_limit is not None and not any(
            "_index" in row for row in self.data
        ):
            return "row"
        return "hit"
