"""The replies of the REST search API, ``/api/search/v1/``.

A search reply comes in one of two forms:
- a **hit reply**: rows of ``{_index, _id, _score, _source, sort}``;
- a **row reply**: rows of ``{_source}``, with ``maxLimit`` in its ``metaData``.
"""

from typing import Literal

from pydantic import Field

from pyvelo.core import VcoModel

__all__ = ["ReplyForm", "SearchMeta", "SearchReply", "SearchRow", "search_method"]

type ReplyForm = Literal["hit", "row"]


class SearchMeta(VcoModel):
    limit: int | None = None
    """The page size the VCO used."""
    more: bool = False
    """True when rows remain past this page; False when the reply omits it."""
    max_limit: int | None = None
    """The largest page size a row reply allows; absent on hit replies."""


class SearchRow(VcoModel):
    index: str | None = Field(default=None, alias="_index")
    """The search index the row is in; hit replies only."""
    id_: str | None = Field(default=None, alias="_id")
    """The row's ID within its index; hit replies only."""
    source: dict[str, object] = Field(alias="_source")
    """The row's values."""


class SearchReply(VcoModel):
    count: int
    """The number of rows that match, across every page."""
    data: list[SearchRow] = Field(default_factory=list)
    """The page's rows; empty when the page starts past the VCO's result window."""
    meta_data: SearchMeta = Field(default_factory=SearchMeta)

    @property
    def form(self) -> ReplyForm:
        """``"row"`` for a row reply, ``"hit"`` for a hit reply."""
        if self.meta_data.max_limit is not None and not any(
            row.index is not None for row in self.data
        ):
            return "row"
        return "hit"


def search_method(resource: str) -> str:
    """The method name recorded for a GET on a search resource."""
    return f"search/{resource}"
