import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final, Literal, Protocol

from pyvelo.engine.json import (
    ABSENT,
    Json,
    Value,
)
from pyvelo.engine.names import (
    NameLookup,
)
from pyvelo.engine.paths import (
    Path,
)
from pyvelo.engine.places import (
    Scope,
)
from pyvelo.engine.secrets import SecretRun

type DocumentRule = Literal[
    "not_json",
    "unknown_key",
    "directive",
    "duplicate",
    "null_refused",
    "masked_secret",
    "secret_unavailable",
    "secret_unreadable",
    "reference_not_scalar",
    "server_owned",
    "dead_field",
    "layer",
    "invalid",
    "names",
    "exists",
    "no_item",
    "several_items",
    "anchor",
    "anchor_profile",
    "nothing_to_delete",
    "close_name",
    "owns_place",
    "reset_place",
    "address",
    "compose",
    "not_expressible",
    "flag_contradicts",
    "marker_stated",
    "choice_and_field",
    "choice_unsupported",
    "deprecated",
    "substance",
    "both_names",
    "name_is_another_id",
    "record",
    "both_changed",
    "item_incomplete",
    "vco_generated",
    "reference_not_secret",
    "form_unknown",
    "unstated_without_default",
    "complete_redundant",
    "literal_secret",
    "profile_needed",
    "profile_item_returns",
    "membership_disagrees",
    "profile_refreshes",
    "nothing_to_inherit",
    "reset_by_take_over",
]


MARKER_STATED = (
    "the VCO never reads this key and decides by presence; the engine sets it as "
    "the UI does when this object changes, so leave it out"
)
FLAG_OFF_BESIDE_VALUES = (
    "an edge inherits this object by leaving its copy out, so a copy with its flag "
    "off has no meaning; state the field as null to inherit, or leave out override "
    "to override"
)
FLAG_CONTRADICTS = (
    "the change would never reach the Edge while this object inherits from its "
    "profile; state override: true or leave the flag out to make the object the "
    "edge's own, or drop the change to keep it inherited"
)
ID_FREED_AND_TAKEN = (
    "one write would free this ID and give it to another item, so the change "
    "could not tell the two items apart; save the delete and the hand-over in "
    "turn, or state the list as a whole value"
)
PROFILE_NEEDED = (
    "this section inherits from the edge's profile, and without the profile the "
    "change cannot tell whether what the edge stores here is kept or removed; "
    "give the profile to make the change"
)
PROFILE_NEEDED_TO_OVERRIDE = (
    "this section inherits from the edge's profile, and an edit of part of it makes "
    "the edge's own copy of what the profile runs; without the profile that copy "
    "would start from defaults and drop what the Edge runs; give the profile to "
    "make the change"
)
EXPORT_NEEDS_PROFILE = (
    "an edge export without its profile cannot tell which of an inheriting item's "
    "values are the edge's own, so reading it back could silently write values the "
    "edge does not run; export the edge with its profile"
)
NOTHING_TO_INHERIT = (
    "the profile holds no such item, so an edge copy with its override off would "
    "inherit nothing and silently drop what the Edge runs here; delete the item to "
    "drop it, or leave out override to keep it the edge's own"
)
UNSTATED_WITHOUT_DEFAULT = (
    "a complete document that leaves a field out says it takes its default, and "
    "this field has none, so the change cannot tell what to write; state the field"
)
COMPLETE_REDUNDANT = (
    "a complete document already owns every place it names and enforces it, so "
    "this option would be silently ignored; drop owns, resets and enforce: false "
    "from the call"
)
FORM_UNKNOWN = (
    "the only form is complete, and any other would be read as a patch that "
    "silently leaves out what the document means to own; state _form: complete, "
    "or leave _form out for a patch"
)
PROFILE_ITEM_RETURNS = (
    "the profile has this item and adds it back to the edge at its next change, so "
    "the removal would silently undo itself; state override: false to run the "
    "profile's item, or take the item over and disable it to stop it"
)
PROFILE_LIST_CLEARED = (
    "an edge with no routed interfaces of its own runs every routed interface its "
    "profile defines, with the profile's settings; to stop one, list it on the edge "
    "and disable it"
)
PROFILE_REFRESHES = (
    "the VCO copies the profile's value here into the edge at every profile change, "
    "so an edge value would silently go back to the profile's; change it on the "
    "profile, or leave it out"
)
RESET_BY_TAKE_OVER = (
    "this change takes the item over from its profile, and a taken-over item "
    "starts from its default, which holds none of the entries this list holds "
    "now; an edit of one entry would silently be read as a new entry, and adding "
    "or deleting one entry would silently drop the others; state the list whole, "
    "listing every entry to keep"
)
DEFAULT_REPLACES_PROFILE = (
    "taking this section or item over starts it from its default, so these fields "
    "stop running the profile's values; state them to keep them"
)
ITEM_STARTS_FROM_DEFAULT = (
    "taking this item over starts it from its default, so {groups}"
)
ITEM_MOVES_FIELDS = (
    "{fields} stop running the profile's values (state them to keep them)"
)
ITEM_DROPS_EDGE_VALUES = (
    "the edge's own values {values} do not fit {fits} and would silently be "
    "dropped (to keep them, state the {switches} the edge runs, with those values)"
)
ITEM_STATED_UNFIT = (
    "the stated values {values} do not fit {fits}, so the item would silently not "
    "run them (to run them, state the {switches} they need with them)"
)


type ReadingNote = Literal[
    "nothing_to_delete",
    "close_name",
    "not_idempotent",
    "default_replaces_profile",
]
type NoteRule = ReadingNote | Literal["ref_row_disagrees", "likely_rename", "released"]


class DocumentError(ValueError):
    path: Path
    rule: DocumentRule
    data: Mapping[str, Json]

    def __init__(
        self, path: Path, rule: DocumentRule, data: Mapping[str, Json] | None = None
    ) -> None:
        super().__init__(f"{rule} at {path.steps}")
        self.path = path
        self.rule = rule
        self.data = {} if data is None else data


@dataclass(frozen=True, slots=True)
class Note:
    path: Path
    rule: NoteRule
    names: tuple[str, ...] = ()
    why: str = ""


def new_uuid(_: Path) -> Json:
    return str(uuid.uuid4())


UNSCOPED = Scope()


class RouteServices(Protocol):
    def hub_service(self, segment_id: int, hub_logical_id: str) -> str | None: ...


type ItemKey = tuple[str, int | None, str | int | None]


@dataclass(frozen=True, slots=True)
class ItemNames:
    """The names of the items each named set's lists give, mapped to their IDs."""

    named: Mapping[ItemKey, Mapping[str, str]] = field(
        default_factory=dict[ItemKey, Mapping[str, str]]
    )

    def __or__(self, other: "ItemNames") -> "ItemNames":
        merged = {key: dict(names) for key, names in self.named.items()}
        for key, names in other.named.items():
            merged.setdefault(key, {}).update(names)
        return ItemNames(merged)


NO_ITEMS: Final = ItemNames()


@dataclass(frozen=True, slots=True)
class Context:
    scope: Scope = UNSCOPED
    profile: Value = ABSENT
    names: NameLookup | None = None
    route_services: RouteServices | None = None
    new_id: Callable[[Path], Json] = field(default=new_uuid, compare=False)
    secrets: SecretRun | None = field(default=None, compare=False)
    items: ItemNames = field(default=NO_ITEMS, compare=False)


@dataclass(frozen=True, slots=True)
class Reading:
    value: Json
    notes: tuple[Note, ...] = ()
    pins: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class Levels:
    """Documents read in turn, each over what the one before it gives."""

    levels: tuple[Json, ...]


type Document = Json | Levels
