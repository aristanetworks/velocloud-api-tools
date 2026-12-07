import itertools
import uuid
from typing import cast

import pytest
from pydantic import MISSING
from pyvelo.client.models.configuration.wan.link import WanLink
from pyvelo.client.models.configuration.wan.root import WanData
from pyvelo.core import VcoModel
from pyvelo.engine.diff import Add, Edit, Set, diff
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.draft import edit_one
from pyvelo.engine.export import named
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

WAN = schema_of(MODULE_ROOTS["WAN"])
EDGE_WAN = Scope(layer="edge", module="WAN")
MPLS_ID = "00000000-0000-0000-0000-00000000000a"
COMCAST_ID = "00000000-0000-0000-0000-00000000000b"


def link(
    internal_id: str, name: str, interface: str, discovery: str, mode: str
) -> dict[str, Json]:
    return {
        "logicalId": f"logical-{name}",
        "internalId": internal_id,
        "addressingVersion": "IPv4",
        "discovery": discovery,
        "mode": mode,
        "type": "WIRED",
        "name": name,
        "interfaces": [interface],
        "MTU": 1500,
        "description": "",
    }


def network(internal_id: str, name: str, interface: str) -> dict[str, Json]:
    return {
        "mode": "dynamic",
        "name": name,
        "logicalId": f"logical-{name}",
        "internalId": internal_id,
        "type": "ETHERNET",
        "interface": interface,
        "addressingVersion": "IPv4",
    }


MPLS = link(MPLS_ID, "MPLS", "GE3", "USER_DEFINED", "PRIVATE")
COMCAST = link(COMCAST_ID, "Comcast", "GE4", "AUTO_DISCOVERED", "PUBLIC")
MPLS_NET = network(MPLS_ID, "MPLS", "GE3")
COMCAST_NET = network(COMCAST_ID, "Comcast", "GE4")


def stored() -> dict[str, Json]:
    return {"links": [MPLS, COMCAST], "networks": [MPLS_NET, COMCAST_NET]}


def read(document: Json, held: Json) -> dict[str, Json]:
    value = read_document(WAN, document, held, ctx=Context(EDGE_WAN)).value
    assert is_dict(value)
    return value


def links_of(value: dict[str, Json]) -> dict[str, dict[str, Json]]:
    found = value["links"]
    assert is_list(found)
    return {
        cast("str", item["name"]): item for item in cast("list[dict[str, Json]]", found)
    }


def refusal(document: Json, held: Json) -> DocumentError:
    with pytest.raises(DocumentError) as caught:
        read_document(WAN, document, held, ctx=Context(EDGE_WAN))
    return caught.value


@pytest.mark.parametrize(
    "named",
    [
        {"name": "MPLS"},
        {"interfaces": ["GE3"]},
        {"name": "MPLS", "interfaces": ["GE3"]},
    ],
    ids=["by_name", "by_interface", "by_both"],
)
def test_a_list_value_naming_a_stored_link_changes_only_its_stated_fields(
    named: dict[str, Json],
) -> None:
    document: Json = {"links": [{**named, "MTU": 1400}]}
    value = read(document, stored())
    assert value["links"] == [{**MPLS, "MTU": 1400}, COMCAST]
    assert value["networks"] == [MPLS_NET, COMCAST_NET]
    assert diff(WAN, value, read(document, value), EDGE_WAN) == ()


def test_a_list_value_naming_the_auto_discovered_link_adopts_it() -> None:
    document: Json = {"links": [{"name": "Comcast", "description": "cable"}]}
    value = read(document, stored())
    links = links_of(value)
    assert links["Comcast"] == {**COMCAST, "description": "cable"}
    assert "MPLS" not in links
    assert value["networks"] == [COMCAST_NET]


def test_an_empty_list_of_links_keeps_the_auto_discovered_link() -> None:
    value = read({"links": []}, stored())
    assert value["links"] == [COMCAST]
    assert value["networks"] == [COMCAST_NET]


def test_an_empty_list_of_links_keeps_a_stored_link_with_no_discovery() -> None:
    unmarked = {k: v for k, v in COMCAST.items() if k != "discovery"}
    held: dict[str, Json] = {"links": [MPLS, unmarked], "networks": [MPLS_NET]}
    assert read({"links": []}, held)["links"] == [unmarked]


def test_a_list_of_networks_keeps_the_entries_of_the_links_that_stay() -> None:
    value = read({"links": [{"name": "MPLS"}], "networks": []}, stored())
    assert value["networks"] == [MPLS_NET, COMCAST_NET]


def test_a_list_of_networks_drops_the_entry_of_a_link_that_goes() -> None:
    value = read({"links": [], "networks": []}, stored())
    assert value["networks"] == [COMCAST_NET]


def test_a_list_of_networks_names_an_entry_by_interface() -> None:
    document: Json = {"networks": [{"interface": "GE3", "gateway": "10.0.0.1"}]}
    value = read(document, stored())
    assert value["networks"] == [{**MPLS_NET, "gateway": "10.0.0.1"}, COMCAST_NET]


def test_a_link_name_two_stored_links_hold_is_refused_in_a_list_value() -> None:
    twin = link(
        "00000000-0000-0000-0000-00000000000c", "MPLS", "GE5", "USER_DEFINED", "PRIVATE"
    )
    held: Json = {"links": [MPLS, twin, COMCAST]}
    error = refusal({"links": [{"name": "MPLS", "MTU": 1400}]}, held)
    assert error.rule == "several_items"
    assert error.path == Path((FieldStep("links"), AtStep(0)))


def test_a_link_name_two_stored_links_hold_is_refused_in_a_map_value() -> None:
    twin = link(
        "00000000-0000-0000-0000-00000000000c", "MPLS", "GE5", "USER_DEFINED", "PRIVATE"
    )
    held: Json = {"links": [MPLS, twin, COMCAST]}
    error = refusal({"links": {"MPLS": {"MTU": 1400}}}, held)
    assert error.rule == "several_items"
    assert error.path == Path((FieldStep("links"), ItemStep("MPLS")))


def test_a_new_link_is_user_defined() -> None:
    document: Json = {"links": [{"name": "Backup", "interfaces": ["GE5"]}]}
    links = links_of(read(document, stored()))
    assert links["Backup"]["discovery"] == "USER_DEFINED"
    assert links["Backup"].get("internalId") is None
    assert set(links) == {"Backup", "Comcast"}


def test_a_new_link_stating_auto_discovered_is_refused() -> None:
    item: Json = {
        "name": "Backup",
        "interfaces": ["GE5"],
        "discovery": "AUTO_DISCOVERED",
    }
    error = refusal({"links": [item]}, stored())
    assert error.rule == "vco_generated"
    assert error.path == Path((FieldStep("links"), AtStep(0), FieldStep("discovery")))


def test_a_link_a_draft_appends_stating_auto_discovered_is_refused() -> None:
    item = WanLink.model_validate(
        {
            "name": "Backup",
            "interfaces": ["GE5"],
            "type": "WIRED",
            "discovery": "AUTO_DISCOVERED",
        }
    )
    with (
        pytest.raises(DocumentError) as raised,
        edit_one(WanData, stored(), layer="edge") as (wan, _),
    ):
        wan.links.append(item)  # pyright: ignore[reportAttributeAccessIssue] (MISSING default)
    assert raised.value.rule == "vco_generated"
    assert raised.value.path == Path(
        (FieldStep("links"), AtStep(2), FieldStep("discovery"))
    )


def test_a_link_a_draft_appends_is_user_defined() -> None:
    item = WanLink.model_validate(
        {"name": "Backup", "interfaces": ["GE5"], "type": "WIRED"}
    )
    with edit_one(WanData, stored(), layer="edge") as (wan, draft):
        wan.links.append(item)  # pyright: ignore[reportAttributeAccessIssue] (MISSING default)
    ((edit,),) = draft.edits().values()
    assert isinstance(edit, Add)
    assert is_dict(edit.item)
    assert edit.item["discovery"] == "USER_DEFINED"


def test_an_added_link_in_a_map_stating_auto_discovered_is_refused() -> None:
    item: Json = {
        "_op": "add",
        "name": "Backup",
        "interfaces": ["GE5"],
        "discovery": "AUTO_DISCOVERED",
    }
    error = refusal({"links": {"+": item}}, stored())
    assert error.rule == "vco_generated"
    assert error.path == Path(
        (FieldStep("links"), ItemStep("+"), FieldStep("discovery"))
    )


def test_an_explicit_delete_removes_the_auto_discovered_link() -> None:
    value = read({"links": {"Comcast": {"_op": "delete"}}}, stored())
    assert value["links"] == [MPLS]
    assert value["networks"] == [MPLS_NET]


class WanHolder(VcoModel):
    wan: WanData | MISSING = MISSING


HOLDER = schema_of(WanHolder)


def read_exact(wan: dict[str, Json], held: Json | None = None) -> dict[str, Json]:
    document: Json = {"wan": {"_exact": wan}}
    before: Json = {"wan": stored() if held is None else held}
    value = read_document(HOLDER, document, before, ctx=Context(EDGE_WAN))
    assert is_dict(value.value)
    found = value.value["wan"]
    assert is_dict(found)
    return found


def test_an_exact_map_of_links_keeps_the_auto_discovered_link_and_its_network() -> None:
    value = read_exact({"links": {}, "networks": {}})
    assert value["links"] == [COMCAST]
    assert value["networks"] == [COMCAST_NET]


def test_an_exact_map_deletes_the_auto_discovered_link_when_told() -> None:
    value = read_exact({"links": {"Comcast": {"_op": "delete"}}, "networks": {}})
    assert value["links"] == []
    assert value["networks"] == []


@pytest.mark.parametrize(
    "second",
    [
        {"name": "MPLS"},
        {"interfaces": ["GE3"]},
        {"name": "MPLS", "interfaces": ["GE3"]},
    ],
    ids=["by_name", "by_interface", "by_both"],
)
def test_two_items_naming_one_stored_link_are_refused_at_the_second(
    second: dict[str, Json],
) -> None:
    document: Json = {"links": [{"name": "MPLS", "MTU": 1400}, {**second, "MTU": 1300}]}
    error = refusal(document, stored())
    assert error.rule == "duplicate"
    assert error.path == Path((FieldStep("links"), AtStep(1)))


def test_a_link_built_in_python_is_user_defined() -> None:
    assert WanLink.model_validate({"name": "Backup", "type": "WIRED"}).discovery == (
        "USER_DEFINED"
    )


def test_an_explicit_delete_of_a_link_removes_its_network() -> None:
    value = read({"links": {"MPLS": {"_op": "delete"}}}, stored())
    assert value["links"] == [COMCAST]
    assert value["networks"] == [COMCAST_NET]


def test_a_list_value_leaving_out_a_link_removes_its_network() -> None:
    value = read({"links": [{"name": "Comcast"}]}, stored())
    assert value["links"] == [COMCAST]
    assert value["networks"] == [COMCAST_NET]


def test_a_changed_link_keeps_its_network() -> None:
    value = read({"links": {"MPLS": {"MTU": 1400}}}, stored())
    assert value["networks"] == [MPLS_NET, COMCAST_NET]


COMCAST_KEY = ItemStep((COMCAST_ID, "IPv4"))
MPLS_KEY = ItemStep((MPLS_ID, "IPv4"))


def changes(value: dict[str, Json], held: Json | None = None) -> set[Edit]:
    return set(diff(WAN, stored() if held is None else held, value, EDGE_WAN))


def renamed(where: ItemStep, before: str) -> Set:
    return Set(Path((FieldStep("links"), where, FieldStep("name"))), before, "Fiber")


def test_a_list_value_renames_the_auto_discovered_link_on_its_interface() -> None:
    document: Json = {
        "links": [{"name": "MPLS"}, {"name": "Fiber", "interfaces": ["GE4"]}]
    }
    value = read(document, stored())
    assert value["links"] == [MPLS, {**COMCAST, "name": "Fiber"}]
    assert value["networks"] == [MPLS_NET, COMCAST_NET]
    assert changes(value) == {renamed(COMCAST_KEY, "Comcast")}
    assert diff(WAN, value, read(document, value), EDGE_WAN) == ()


def test_a_list_value_renames_a_user_defined_link_on_its_interface() -> None:
    document: Json = {
        "links": [{"name": "Fiber", "interfaces": ["GE3"]}, {"name": "Comcast"}]
    }
    value = read(document, stored())
    assert value["links"] == [{**MPLS, "name": "Fiber"}, COMCAST]
    assert value["networks"] == [MPLS_NET, COMCAST_NET]
    assert changes(value) == {renamed(MPLS_KEY, "MPLS")}
    assert diff(WAN, value, read(document, value), EDGE_WAN) == ()


def test_a_list_value_naming_an_interface_two_stored_links_hold_is_refused() -> None:
    twin = link(
        "00000000-0000-0000-0000-00000000000c",
        "Backup",
        "GE4",
        "USER_DEFINED",
        "PUBLIC",
    )
    held: Json = {"links": [MPLS, COMCAST, twin]}
    error = refusal({"links": [{"name": "Fiber", "interfaces": ["GE4"]}]}, held)
    assert error.rule == "several_items"
    assert error.path == Path((FieldStep("links"), AtStep(0)))
    assert error.data == {"positions": [1, 2]}


@pytest.mark.parametrize("reverse", [False, True], ids=["kept_first", "added_first"])
@pytest.mark.parametrize(
    "kept",
    [{"name": "Comcast", "interfaces": ["GE4"]}, {"name": "Comcast"}],
    ids=["by_both", "by_name"],
)
def test_a_list_value_adds_a_link_on_the_interface_of_a_kept_link(
    kept: dict[str, Json], *, reverse: bool
) -> None:
    items: list[Json] = [kept, {"name": "Fiber", "interfaces": ["GE4"]}]
    document: Json = {"links": [*(items[::-1] if reverse else items), {"name": "MPLS"}]}
    links = links_of(read(document, stored()))
    assert set(links) == {"MPLS", "Comcast", "Fiber"}
    assert links["Comcast"] == COMCAST
    assert links["Fiber"].get("internalId") not in {MPLS_ID, COMCAST_ID}
    assert links["Fiber"]["interfaces"] == ["GE4"]


@pytest.mark.parametrize("reverse", [False, True], ids=["kept_first", "renamed_first"])
def test_a_list_value_renames_the_one_unpaired_link_on_a_shared_interface(
    *, reverse: bool
) -> None:
    twin = link(
        "00000000-0000-0000-0000-00000000000c",
        "Backup",
        "GE4",
        "USER_DEFINED",
        "PUBLIC",
    )
    items: list[Json] = [{"name": "Comcast"}, {"name": "Fiber", "interfaces": ["GE4"]}]
    document: Json = {"links": items[::-1] if reverse else items}
    links = links_of(read(document, {"links": [COMCAST, twin]}))
    assert links == {"Comcast": COMCAST, "Fiber": {**twin, "name": "Fiber"}}


def test_two_renames_of_one_stored_link_are_refused_in_either_order() -> None:
    items: list[Json] = [
        {"name": "Fiber", "interfaces": ["GE4"]},
        {"name": "Cable", "interfaces": ["GE4"]},
    ]
    for listed in (items, items[::-1]):
        assert refusal({"links": listed}, stored()).rule == "duplicate"


def test_a_former_name_renames_a_link() -> None:
    document: Json = {"links": {"Fiber": {"_was": ["Comcast"]}}}
    value = read(document, stored())
    assert value["links"] == [MPLS, {**COMCAST, "name": "Fiber"}]
    assert value["networks"] == [MPLS_NET, COMCAST_NET]
    assert changes(value) == {renamed(COMCAST_KEY, "Comcast")}
    assert diff(WAN, value, read(document, value), EDGE_WAN) == ()


def test_a_former_name_renames_a_network_entry() -> None:
    document: Json = {"networks": {"Fiber": {"_was": ["Comcast"]}}}
    value = read(document, stored())
    assert value["links"] == [MPLS, COMCAST]
    assert value["networks"] == [MPLS_NET, {**COMCAST_NET, "name": "Fiber"}]
    where = Path((FieldStep("networks"), COMCAST_KEY, FieldStep("name")))
    assert changes(value) == {Set(where, "Comcast", "Fiber")}
    assert diff(WAN, value, read(document, value), EDGE_WAN) == ()


def test_an_exact_object_naming_stored_links_plans_only_its_stated_changes() -> None:
    def unkeyed(item: dict[str, Json]) -> dict[str, Json]:
        return {k: v for k, v in item.items() if k != "internalId"}

    wan: dict[str, Json] = {
        "links": {
            "MPLS": unkeyed(MPLS),
            "Comcast": {**unkeyed(COMCAST), "description": "cable"},
        },
        "networks": {"MPLS": MPLS_NET, "Comcast": COMCAST_NET},
    }
    value = read_exact(wan)
    assert value["links"] == [MPLS, {**COMCAST, "description": "cable"}]
    assert value["networks"] == [MPLS_NET, COMCAST_NET]
    where = Path((FieldStep("links"), COMCAST_KEY, FieldStep("description")))
    assert changes(value) == {Set(where, "", "cable")}
    assert read_exact(wan, value) == value


GOLD_ID = "00000000-0000-0000-0000-0000000000c1"
SILVER_ID = "00000000-0000-0000-0000-0000000000c2"
BRONZE_ID = "00000000-0000-0000-0000-0000000000c3"


def cos(name: str, pct: int, cos_id: str | None = None) -> Json:
    entry: dict[str, Json] = {"name": name, "bandwidthPct": pct, "dscpTags": []}
    return entry if cos_id is None else {**entry, "id": cos_id}


CLASSES: list[Json] = [
    cos("Gold", 50, GOLD_ID),
    cos("Silver", 30, SILVER_ID),
    cos("Bronze", 20, BRONZE_ID),
]


def with_classes(classes: list[Json]) -> dict[str, Json]:
    link: Json = {**MPLS, "classesOfService": {"classesOfService": classes}}
    return {"links": [link], "networks": [MPLS_NET]}


def classes_doc_of(statement: Json) -> Json:
    return {"links": {"MPLS": {"classesOfService": {"classesOfService": statement}}}}


def classes_doc(classes: list[Json]) -> Json:
    return classes_doc_of(classes)


def read_classes(classes: list[Json], held: Json) -> dict[str, Json]:
    ids = itertools.count(0xF0)
    ctx = Context(EDGE_WAN, new_id=lambda _: str(uuid.UUID(int=next(ids))))
    value = read_document(WAN, classes_doc(classes), held, ctx=ctx).value
    assert is_dict(value)
    return value


def ids_by_name(value: dict[str, Json]) -> list[tuple[Json, Json]]:
    found = links_of(value)["MPLS"]["classesOfService"]
    assert is_dict(found)
    entries = cast("list[dict[str, Json]]", found["classesOfService"])
    return [(entry.get("name"), entry.get("id")) for entry in entries]


def settled(classes: list[Json], value: dict[str, Json]) -> bool:
    again = read_classes(classes, value)
    return diff(WAN, value, again, EDGE_WAN) == ()


def test_a_class_inserted_first_without_ids_leaves_the_stored_ids_in_place() -> None:
    held = with_classes(CLASSES)
    classes = [cos("Platinum", 5), cos("Gold", 50), cos("Silver", 25)]
    classes += [cos("Bronze", 20)]
    value = read_classes(classes, held)
    names = ids_by_name(value)
    assert names[1:] == [
        ("Gold", GOLD_ID),
        ("Silver", SILVER_ID),
        ("Bronze", BRONZE_ID),
    ]
    assert names[0][0] == "Platinum"
    assert names[0][1] not in {GOLD_ID, SILVER_ID, BRONZE_ID, None}
    edits = diff(WAN, held, value, EDGE_WAN)
    assert sum(isinstance(edit, Add) for edit in edits) == 1
    assert settled(classes, value)


def test_classes_reordered_without_ids_keep_their_ids() -> None:
    classes = [cos("Bronze", 20), cos("Gold", 50), cos("Silver", 30)]
    value = read_classes(classes, with_classes(CLASSES))
    want = [("Bronze", BRONZE_ID), ("Gold", GOLD_ID), ("Silver", SILVER_ID)]
    assert ids_by_name(value) == want
    assert settled(classes, value)


def test_a_class_removed_from_the_middle_without_ids_leaves_the_others_ids() -> None:
    classes = [cos("Gold", 50), cos("Bronze", 20)]
    value = read_classes(classes, with_classes(CLASSES))
    assert ids_by_name(value) == [("Gold", GOLD_ID), ("Bronze", BRONZE_ID)]
    assert settled(classes, value)


def test_a_class_renamed_under_its_id_keeps_the_id() -> None:
    classes = [cos("Gold", 50, GOLD_ID), cos("Premium", 30, SILVER_ID)]
    classes += [cos("Bronze", 20, BRONZE_ID)]
    value = read_classes(classes, with_classes(CLASSES))
    want = [("Gold", GOLD_ID), ("Premium", SILVER_ID), ("Bronze", BRONZE_ID)]
    assert ids_by_name(value) == want
    assert settled(classes, value)


def test_exported_classes_read_back_with_nothing_to_change() -> None:
    held = with_classes(CLASSES)
    exported = named(WAN, held, EDGE_WAN)
    reading = read_document(WAN, exported, held, ctx=Context(EDGE_WAN))
    assert plan_edits(WAN, held, reading, EDGE_WAN) == ()


def test_stored_classes_without_ids_pair_by_name() -> None:
    held = with_classes([cos("Gold", 50), cos("Silver", 30)])
    classes = [cos("Silver", 25), cos("Gold", 50)]
    value = read_classes(classes, held)
    found = links_of(value)["MPLS"]["classesOfService"]
    assert is_dict(found)
    entries = cast("list[dict[str, Json]]", found["classesOfService"])
    assert [entry["name"] for entry in entries] == ["Silver", "Gold"]
    assert entries[0]["bandwidthPct"] == 25
    assert all("id" not in entry for entry in entries)
    assert settled(classes, value)


@pytest.mark.parametrize(
    "statement",
    [
        [cos("Gold", 50, GOLD_ID), {"bandwidthPct": 10, "dscpTags": []}],
        {"+": {"_op": "add", "bandwidthPct": 10, "dscpTags": []}},
    ],
    ids=["list", "add"],
)
def test_a_class_added_without_a_name_is_refused(statement: Json) -> None:
    held = with_classes([cos("Gold", 50, GOLD_ID)])
    error = refusal(classes_doc_of(statement), held)
    assert error.rule == "invalid"
    assert error.path is not None
    assert FieldStep("name") in error.path.steps


def test_a_stored_class_without_a_name_still_reads() -> None:
    nameless: Json = {"bandwidthPct": 50, "dscpTags": [], "id": GOLD_ID}
    held = with_classes([nameless])
    value = read({"links": {"MPLS": {"MTU": 1400}}}, held)
    found = links_of(value)["MPLS"]["classesOfService"]
    assert is_dict(found)
    assert found["classesOfService"] == [nameless]
