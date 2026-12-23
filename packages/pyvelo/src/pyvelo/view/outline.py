"""The outline of a tenant: its profiles, and the edges on each."""

from typing import Final

from pyvelo.core.json import Json, dig
from pyvelo.manage.observe import Listing
from pyvelo.manage.snapshot import edge_record_family, vco_name
from pyvelo.view.answer import Item, shown_name

_UNLISTED: Final = "profile not given by the edge list"


def profile_of(edge: dict[str, Json]) -> str | None:
    """The name of the profile the edge list gives for its row *edge*, if it does."""
    name = dig(edge, "configuration", "enterprise", "name")
    return name if isinstance(name, str) else None


def outline_items(
    listing: Listing, match: str | None, *, counts_only: bool
) -> list[Item]:
    """A heading per profile with its edge count, and a line per edge under it."""
    wanted = "" if match is None else match.casefold()
    by_profile: dict[str | None, list[dict[str, Json]]] = {
        name: [] for name in sorted(map(vco_name, listing.profiles))
    }
    for edge in sorted(listing.edges, key=vco_name):
        by_profile.setdefault(profile_of(edge), []).append(edge)
    items: list[Item] = []
    for profile, edges in by_profile.items():
        label = _UNLISTED if profile is None else f"profile {shown_name(profile)}"
        heading = f"{label}  {len(edges)} edge{'' if len(edges) == 1 else 's'}"
        listed = [e for e in edges if wanted in vco_name(e).casefold()]
        if listed and not counts_only:
            items += [
                Item(
                    heading,
                    f"  edge {shown_name(vco_name(e))}  {edge_record_family(e)}",
                )
                for e in listed
            ]
        elif wanted in (profile or "").casefold():
            items.append(Item(heading))
    return items
