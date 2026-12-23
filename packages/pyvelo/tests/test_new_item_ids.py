"""``NewItemId``: an ID the library makes when it builds an item, never on a parse."""

import copy
import json
import uuid
from typing import Annotated, Any

import pytest
from pydantic import MISSING, Field
from pyvelo.client.models.configuration.device_settings.segment import (
    BgpFilter,
    BgpNeighbor,
    SegmentBgp,
)
from pyvelo.client.models.configuration.wan.link import WanLinkCosEntry
from pyvelo.client.module_plan import ModulePlan
from pyvelo.client.module_write import plan_module
from pyvelo.client.schemas.configuration import (
    DeviceSettingsConfigurationModule,
    WanConfigurationModule,
)
from pyvelo.core import (
    Alias,
    ByPresence,
    ConfigContext,
    Default,
    Edge,
    Inheritable,
    KeyField,
    Layered,
    NewItemId,
    Owned,
    VcoModel,
    add,
    fill_new_item_ids,
)
from pyvelo.core import walk as walk_module
from pyvelo.core.field_kind import L
from pyvelo.core.fields import is_new_item_id
from pyvelo.core.walk import new_item_id_models
from pyvelo.testing import make_module_json

READ_ID = "11111111-2222-4333-8444-555555555555"


class Leaf(VcoModel):
    name: str
    id_: Annotated[uuid.UUID | MISSING, Alias("id"), NewItemId()] = MISSING


class Tree(VcoModel):
    leaves: Annotated[list[Leaf], KeyField("name", alt="id_")] = Field(
        default_factory=list
    )
    one: Leaf | MISSING = MISSING


class Plain(VcoModel):
    plain: list[Leaf] = Field(default_factory=list)


class Unmarked(VcoModel):
    name: str = ""


def _leaves(tree: Tree) -> list[Leaf]:
    found = list(tree.leaves)
    if isinstance(tree.one, Leaf):
        found.append(tree.one)
    return found


def _has_key(value: object, key: str) -> bool:
    if isinstance(value, dict):
        return key in value or any(_has_key(v, key) for v in value.values())
    if isinstance(value, list):
        return any(_has_key(v, key) for v in value)
    return False


def _is_v4(value: object) -> bool:
    return isinstance(value, uuid.UUID) and value.version == 4


def test_a_parse_makes_no_id() -> None:
    tree = Tree.model_validate({"leaves": [{"name": "a"}], "one": {"name": "b"}})
    for leaf in _leaves(tree):
        assert leaf.id_ is MISSING
        assert "id_" not in leaf.model_fields_set
    dumped = json.loads(tree.model_dump_json(by_alias=True))
    assert not _has_key(dumped, "id")


def test_a_parse_keeps_the_id_it_reads() -> None:
    tree = Tree.model_validate({"leaves": [{"name": "a", "id": READ_ID}]})
    assert tree.leaves[0].id_ == uuid.UUID(READ_ID)


def test_the_constructor_makes_an_id() -> None:
    first = Leaf(name="a")
    second = Leaf(name="a")
    assert _is_v4(first.id_)
    assert "id_" in first.model_fields_set
    assert first.id_ != second.id_


def test_the_constructor_fills_models_it_built_from_data() -> None:
    tree = Tree(leaves=[{"name": "a"}], one={"name": "b"})  # pyright: ignore[reportArgumentType]
    for leaf in _leaves(tree):
        assert _is_v4(leaf.id_)


def test_a_model_instance_passed_to_a_constructor_is_left_as_it_is() -> None:
    read = Leaf.model_validate({"name": "a"})
    tree = Tree(leaves=[read], one=read)
    assert tree.leaves[0] is read
    assert read.id_ is MISSING


def test_a_model_below_a_passed_instance_is_left_as_it_is() -> None:
    class Forest(VcoModel):
        trees: list[Tree] = Field(default_factory=list)
        extra: Leaf | MISSING = MISSING

    read = Tree.model_validate({"leaves": [{"name": "a"}], "one": {"name": "b"}})
    forest = Forest(trees=[read], extra={"name": "c"})  # pyright: ignore[reportArgumentType]
    assert forest.trees[0] is read
    for leaf in _leaves(read):
        assert leaf.id_ is MISSING
    assert isinstance(forest.extra, Leaf)
    assert _is_v4(forest.extra.id_)


def test_an_instance_inside_a_dict_is_left_as_it_is() -> None:
    class Holder(VcoModel):
        by_name: dict[str, Leaf] = Field(default_factory=dict)

    read = Leaf.model_validate({"name": "a"})
    holder = Holder(by_name={"a": read})
    assert holder.by_name["a"] is read
    assert read.id_ is MISSING


def test_a_new_model_with_the_key_of_a_read_one_gets_an_id() -> None:
    read = Leaf.model_validate({"name": "a"})
    tree = Tree(leaves=[read, {"name": "a"}])  # pyright: ignore[reportArgumentType]
    assert tree.leaves[0] is read
    assert read.id_ is MISSING
    assert _is_v4(tree.leaves[1].id_)


def test_many_read_models_are_all_kept() -> None:
    reads = [Leaf.model_validate({"name": f"n{i}"}) for i in range(5000)]
    tree = Tree(leaves=reads)
    assert all(leaf.id_ is MISSING for leaf in tree.leaves)


def test_a_read_model_given_as_owned_is_left_as_it_is() -> None:
    class Owner(Layered[L]):
        leaf: Annotated[
            Inheritable[Leaf], ByPresence(), Default(factory=lambda: Leaf(name=""))
        ] = Field(default=...)
        tree: Annotated[Inheritable[Tree], ByPresence(), Default(factory=Tree)] = Field(
            default=...
        )

    read = Leaf.model_validate({"name": "a"})
    read_tree = Tree.model_validate({"leaves": [{"name": "b"}]})
    kept = Owner[Edge](leaf=Owned(read), tree=Owned(read_tree))  # pyright: ignore[reportUnknownVariableType, reportCallIssue, reportArgumentType]
    assert isinstance(kept.leaf.stored, Leaf)
    assert kept.leaf.stored.id_ is MISSING
    assert isinstance(kept.tree.stored, Tree)
    assert kept.tree.stored.leaves[0].id_ is MISSING

    made = Owner[Edge](leaf={"name": "a"}, tree={"leaves": [{"name": "b"}]})  # pyright: ignore[reportUnknownVariableType, reportCallIssue, reportArgumentType]
    assert isinstance(made.leaf.stored, Leaf)
    assert _is_v4(made.leaf.stored.id_)
    assert isinstance(made.tree.stored, Tree)
    assert _is_v4(made.tree.stored.leaves[0].id_)


def test_an_id_given_to_the_constructor_is_kept() -> None:
    assert Leaf(name="a", id=READ_ID).id_ == uuid.UUID(READ_ID)  # pyright: ignore[reportCallIssue]


def test_copies_make_no_id() -> None:
    tree = Tree.model_validate({"leaves": [{"name": "a"}], "one": {"name": "b"}})
    copies = [
        copy.deepcopy(tree),
        tree.model_copy(),
        tree.model_copy(deep=True),
        tree.for_context(ConfigContext.EDGE),
    ]
    for copied in copies:
        for leaf in _leaves(copied):
            assert leaf.id_ is MISSING


def test_an_add_makes_an_id_and_so_does_a_new_item_of_a_list_value() -> None:
    tree = Tree.model_validate({"leaves": [{"name": "a"}, {"name": "b"}]})
    _ = tree.merge_patch({"leaves": {"c": add({})}})
    by_name = {leaf.name: leaf for leaf in tree.leaves}
    assert _is_v4(by_name["c"].id_)
    assert by_name["a"].id_ is MISSING
    assert by_name["b"].id_ is MISSING

    valued = Tree.model_validate({"leaves": [{"name": "a"}]})
    (read,) = valued.leaves
    _ = valued.merge_patch({"leaves": [{"name": "a"}, {"name": "z"}]})
    assert [leaf.name for leaf in valued.leaves] == ["a", "z"]
    # The item that pairs with the read one is it, still without an ID.
    assert valued.leaves[0] is read
    assert read.id_ is MISSING
    assert _is_v4(valued.leaves[1].id_)


def test_an_add_into_an_undeclared_list_makes_an_id() -> None:
    model = Plain.model_validate({"plain": [{"name": "a"}]})
    _ = model.merge_patch({"plain": {"+": add({"name": "n"})}})
    assert model.plain[0].id_ is MISSING
    assert _is_v4(model.plain[1].id_)


def test_fill_new_item_ids_is_idempotent() -> None:
    tree = Tree.model_validate({"leaves": [{"name": "a"}]})
    fill_new_item_ids(tree)
    first = tree.leaves[0].id_
    assert _is_v4(first)
    fill_new_item_ids(tree)
    assert tree.leaves[0].id_ == first


def test_fill_new_item_ids_skips_what_keep_names() -> None:
    tree = Tree.model_validate({"leaves": [{"name": "a"}], "one": {"name": "b"}})
    fill_new_item_ids(tree, keep=new_item_id_models([tree.leaves[0]]))
    assert tree.leaves[0].id_ is MISSING
    assert _is_v4(_leaves(tree)[1].id_)


def test_classes_without_a_marked_field_skip_the_walk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("walk_fields ran")

    monkeypatch.setattr(walk_module, "walk_fields", refuse)
    assert Unmarked(name="x").name == "x"
    with pytest.raises(AssertionError):
        _ = Leaf(name="a")


# --- the three IDs the UI makes and the VCO does not -----------------------


@pytest.mark.parametrize(
    ("model", "name"),
    [(WanLinkCosEntry, "id"), (BgpFilter, "id_"), (BgpNeighbor, "id_")],
)
def test_the_client_made_ids_are_marked(model: type[VcoModel], name: str) -> None:
    info = model.model_fields[name]
    assert is_new_item_id(info)
    assert info.default is MISSING
    assert info.default_factory is None


LINK = {
    "type": "WIRED",
    "name": "l1",
    "logicalId": "x",
    "internalId": "11111111-1111-4111-8111-111111111111",
}
GLOBAL_SEGMENT = {
    "segmentId": 0,
    "name": "Global Segment",
    "type": "REGULAR",
    "segmentLogicalId": "00000000-0000-4000-8000-000000000000",
}


def test_a_wan_class_read_without_an_id_has_none() -> None:
    link = {**LINK, "classesOfService": {"classesOfService": [{"dscpTags": ["AF11"]}]}}
    row = make_module_json("WAN", {"links": [copy.deepcopy(link)]})
    mod = WanConfigurationModule.model_validate(row)
    links = mod.data.links
    assert links is not MISSING
    assert links[0].classes_of_service.classes_of_service[0].id is MISSING


def bgp_module() -> DeviceSettingsConfigurationModule:
    bgp = {
        "enabled": True,
        "ASN": "65000",
        "neighbors": [{"neighborIp": "10.0.0.1", "neighborAS": "65001"}],
        "filters": [{"name": "f1", "rules": []}],
    }
    raw = {
        "lan": {"networks": [], "interfaces": []},
        "segments": [{"segment": GLOBAL_SEGMENT, "bgp": bgp}],
    }
    return DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", copy.deepcopy(raw), module_id=1)
    )


def bgp_config(mod: DeviceSettingsConfigurationModule) -> SegmentBgp:
    bgp = mod.data.segments[0].bgp
    assert bgp is not MISSING
    return bgp


def bgp_of(plan: ModulePlan) -> dict[str, Any]:
    return plan.data["segments"][0]["bgp"]


def test_an_added_filter_keeps_one_id_across_plans() -> None:
    mod = bgp_module()
    _ = mod.data.merge_patch(
        {
            "segments": {
                "Global Segment": {
                    "bgp": {"filters": {"f2": add({"name": "f2", "rules": []})}}
                }
            }
        }
    )
    filters = bgp_config(mod).filters
    assert [f.name for f in filters] == ["f1", "f2"]
    assert filters[0].id_ is MISSING
    new = filters[1]
    assert _is_v4(new.id_)
    first = bgp_of(plan_module(mod, level=ConfigContext.PROFILE))["filters"]
    second = bgp_of(plan_module(mod, level=ConfigContext.PROFILE))["filters"]
    assert first == second
    read, added = first
    assert "id" not in read
    assert added["id"] == str(new.id_)


def test_a_neighbor_built_by_its_constructor_is_sent_with_its_id() -> None:
    mod = bgp_module()
    new = BgpNeighbor(neighbor_ip="10.0.0.2", neighbor_as="65000")
    assert _is_v4(new.id_)
    bgp_config(mod).neighbors.append(new)
    neighbors = bgp_of(plan_module(mod, level=ConfigContext.PROFILE))["neighbors"]
    read, added = neighbors
    assert "id" not in read
    assert added["id"] == str(new.id_)
