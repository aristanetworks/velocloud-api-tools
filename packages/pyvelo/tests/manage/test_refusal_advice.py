from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Final, NamedTuple

import pytest
from execute_helpers import (
    GROUP_X,
    device_settings_row,
    edge_configuration_named,
    make_port_unreadable,
    run_on,
    with_group,
    writes,
)
from fake_vco import FakeVco
from pyvelo.manage.compare import RefusalKind
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.run import roll_back
from pyvelo.manage.selection import Named
from pyvelo.manage.state import Building
from pyvelo.manage.state_store import Store
from schedule_documents import DOCS, GROUP_ONLY, leaving, retiring
from schedule_helpers import GROUP, SPOKE_2
from state_helpers import unrecorded

NO_GROUP: Final = GROUP_ONLY.without((GROUP,))
RENAMED: Final = with_group(GROUP_ONLY, GROUP_X.name, GROUP.name)
BOTH: Final = with_group(GROUP_ONLY, GROUP_X.name, None)
ONLY_NEW: Final = BOTH.without((GROUP,))
OTHER_ID: Final = 987654


class Setting(NamedTuple):
    fake: FakeVco
    store: Store


type Change = Callable[[FakeVco], None]


class Next(NamedTuple):
    documents: Documents
    change: Change | None = None


class Case(NamedTuple):
    name: str
    setting: Callable[[], Awaitable[Setting]]
    documents: Documents
    message: str
    advice: tuple[Next, ...]


async def applied(documents: Documents) -> Setting:
    fake, store = FakeVco(), Store()
    assert (await run_on(fake, documents, store)).ok
    return Setting(fake, store)


async def group_recorded() -> Setting:
    return await applied(GROUP_ONLY)


def unfinished(setting: Setting, key: ResourceKey) -> Setting:
    state = setting.store.state
    after = replace(
        unrecorded(state, key),
        unfinished=frozenset({key}),
        building={key: Building(state.previous[key].leaves)},
    )
    return Setting(setting.fake, Store(after))


async def group_unfinished() -> Setting:
    return unfinished(await group_recorded(), GROUP)


async def group_unfinished_and_renamed() -> Setting:
    setting = await group_unfinished()
    rename(GROUP.name, "elsewhere")(setting.fake)
    return setting


async def group_unfinished_and_edited() -> Setting:
    setting = await group_unfinished()
    set_prefix("10.7.0.0")(setting.fake)
    return setting


async def group_unfinished_renamed_and_edited() -> Setting:
    setting = await group_unfinished_and_edited()
    rename(GROUP.name, "elsewhere")(setting.fake)
    return setting


async def group_unfinished_and_unreadable() -> Setting:
    fake, store = await group_unfinished()
    fake.store.objects[group_number(fake)]["data"] = []
    return Setting(fake, Store(replace(store.state, building={})))


async def edge_unreadable() -> Setting:
    fake, store = await applied(DOCS)
    configuration = edge_configuration_named(fake, SPOKE_2.name)
    make_port_unreadable(device_settings_row(fake, configuration))
    return Setting(fake, store)


async def edge_unfinished_and_unreadable() -> Setting:
    fake, store = unfinished(await edge_unreadable(), SPOKE_2)
    return Setting(fake, Store(replace(store.state, building={})))


async def group_replaced() -> Setting:
    fake, store = await group_recorded()
    return Setting(fake, Store(replace(store.state, ids={GROUP: OTHER_ID})))


async def group_with_no_values() -> Setting:
    fake, store = await group_recorded()
    return Setting(fake, Store(unrecorded(store.state, GROUP)))


async def group_with_no_values_shown_renamed() -> Setting:
    setting = await group_with_no_values()
    rename(GROUP.name, GROUP_X.name)(setting.fake)
    return setting


async def new_name_with_no_values() -> Setting:
    fake, store = await applied(BOTH)
    return Setting(fake, Store(unrecorded(store.state, GROUP_X)))


async def only_the_new_name_with_no_values() -> Setting:
    fake, store = await new_name_with_no_values()
    store.forget(GROUP)
    return Setting(fake, store)


async def group_deleted_outside() -> Setting:
    setting = await group_recorded()
    delete_group(setting.fake)
    return setting


def group_number(fake: FakeVco, name: str = GROUP.name) -> int:
    (found,) = (n for n, row in fake.store.objects.items() if row["name"] == name)
    return found


def delete_group(fake: FakeVco) -> None:
    del fake.store.objects[group_number(fake)]


def rename(old: str, new: str) -> Change:
    def change(fake: FakeVco) -> None:
        fake.store.objects[group_number(fake, old)]["name"] = new

    return change


def set_prefix(address: str) -> Change:
    def change(fake: FakeVco) -> None:
        row = fake.store.objects[group_number(fake)]
        row["data"] = [{**row["data"][0], "ip": address}]

    return change


UNFINISHED_HELD: Final = (
    "its create has not finished and it holds what the files cannot state, so it is"
    " not deleted; put its file back and apply to finish it, or delete it in the VCO"
)
FINISH: Final = "apply the files that state it, or list it under retire to delete it"
UNFINISHED: Final = "AddressGroup ut1-dc-servers: its create has not finished"
EDITED: Final = 'prefixes["10.7.0.0/16"], prefixes["10.99.0.0/16"] changed in the VCO'
UNDO: Final = "undo the change there, or put its file back and roll it back"
RENAME_BACK: Final = "rename it back to 'ut1-dc-servers' there"
STATE_AGAIN: Final = Next(GROUP_ONLY)
RETIRE: Final = Next(retiring(GROUP_ONLY, GROUP))

CASES: Final = (
    Case(
        "a retired edge that cannot be read",
        edge_unreadable,
        retiring(DOCS, SPOKE_2),
        "refused: Edge ut1-spoke-2: holds what the files cannot state, so it is not"
        " deleted; move it from retire to stop_managing in target.yaml to leave it in"
        " the VCO",
        (Next(leaving(DOCS, SPOKE_2)),),
    ),
    Case(
        "an unfinished edge that cannot be read",
        edge_unfinished_and_unreadable,
        DOCS.without((SPOKE_2,)),
        f"refused: Edge ut1-spoke-2: {UNFINISHED_HELD}",
        (Next(DOCS),),
    ),
    Case(
        "an unfinished group that cannot be read",
        group_unfinished_and_unreadable,
        NO_GROUP,
        f"refused: AddressGroup ut1-dc-servers: {UNFINISHED_HELD}",
        (Next(NO_GROUP, delete_group),),
    ),
    Case(
        "an unfinished edge that cannot be read under stop_managing",
        edge_unfinished_and_unreadable,
        leaving(DOCS, SPOKE_2),
        f"Edge ut1-spoke-2: {UNFINISHED_HELD}",
        (Next(DOCS),),
    ),
    *(
        Case(name, group_unfinished, leaving(GROUP_ONLY, GROUP), message, (advice,))
        for name, message, advice in (
            (
                "an unfinished group, stated again",
                f"{UNFINISHED}; {FINISH}",
                STATE_AGAIN,
            ),
            ("an unfinished group, retired", f"{UNFINISHED}; {FINISH}", RETIRE),
        )
    ),
    *(
        Case(
            f"an unfinished group renamed outside, {name}",
            group_unfinished_and_renamed,
            leaving(GROUP_ONLY, GROUP),
            f"{UNFINISHED} and the VCO shows it as 'elsewhere'; {RENAME_BACK}, then"
            f" {FINISH}",
            (advice._replace(change=rename("elsewhere", GROUP.name)),),
        )
        for name, advice in (("stated again", STATE_AGAIN), ("retired", RETIRE))
    ),
    *(
        Case(
            f"an unfinished group edited outside, {name}",
            group_unfinished_and_edited,
            leaving(GROUP_ONLY, GROUP),
            f"{UNFINISHED} and {EDITED}; {UNDO}, then {FINISH}",
            (advice._replace(change=set_prefix("10.99.0.0")),),
        )
        for name, advice in (("stated again", STATE_AGAIN), ("retired", RETIRE))
    ),
    Case(
        "a rename from a replaced group",
        group_replaced,
        RENAMED,
        "AddressGroup ut1-dc-servers: replaced outside the run: its ID line holds"
        " 987654, but the VCO object with its name has ID 90000; restore the object"
        " before renaming it, or take renamed_from out and list ut1-dc-servers under"
        " stop_managing",
        (Next(leaving(BOTH, GROUP)),),
    ),
    Case(
        "a rename from a group with no recorded values",
        group_with_no_values,
        RENAMED,
        "AddressGroup ut1-dc-servers: has an ID line but no recorded values, so it"
        " cannot be renamed; take renamed_from out and list ut1-dc-servers under"
        " stop_managing; the next apply then creates ut1-dc-x beside it",
        (Next(leaving(BOTH, GROUP)),),
    ),
    Case(
        "a rename from a group with no recorded values the VCO shows renamed",
        group_with_no_values_shown_renamed,
        RENAMED,
        "AddressGroup ut1-dc-servers: has an ID line but no recorded values, so it"
        " cannot be renamed; rename it back to 'ut1-dc-servers' in the VCO, then take"
        " renamed_from out and list ut1-dc-servers under stop_managing; the next apply"
        " then creates ut1-dc-x beside it",
        (Next(leaving(BOTH, GROUP), rename(GROUP_X.name, GROUP.name)),),
    ),
    Case(
        "a rename onto a group with no recorded values",
        new_name_with_no_values,
        RENAMED,
        f"AddressGroup ut1-dc-x: {RefusalKind.UNRECORDED}",
        (Next(leaving(BOTH, GROUP_X)),),
    ),
    Case(
        "a rename onto a group with no recorded values from one never applied",
        only_the_new_name_with_no_values,
        RENAMED,
        f"AddressGroup ut1-dc-x: {RefusalKind.UNRECORDED}",
        (Next(leaving(ONLY_NEW, GROUP_X)),),
    ),
    Case(
        "a recorded group deleted in the VCO",
        group_deleted_outside,
        GROUP_ONLY,
        "refused: AddressGroup ut1-dc-servers: deleted in the VCO; take its file out"
        " and apply, then put it back to create the object again",
        (Next(NO_GROUP), Next(GROUP_ONLY)),
    ),
)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
async def test_following_the_advice_of_a_refusal_ends_it(case: Case) -> None:
    fake, store = await case.setting()
    before, since = store.state, len(fake.calls)
    report = await run_on(fake, case.documents, store)
    assert report.refused == case.message
    assert writes(fake, since) == []
    assert store.state == before
    for documents, change in case.advice:
        if change is not None:
            change(fake)
        assert (await run_on(fake, documents, store)).ok


async def test_an_unfinished_group_edited_outside_can_be_rolled_back() -> None:
    fake, store = await group_unfinished_and_edited()
    report = await roll_back(
        GROUP_ONLY, fake.client(), store, (Named(GROUP),), commit="c"
    )
    assert report.ok
    assert store.state.unfinished == frozenset()


async def test_an_unfinished_group_renamed_and_edited_outside_names_both() -> None:
    fake, store = await group_unfinished_renamed_and_edited()
    report = await run_on(fake, leaving(GROUP_ONLY, GROUP), store)
    assert report.refused == (
        f"{UNFINISHED}, the VCO shows it as 'elsewhere' and {EDITED};"
        f" {RENAME_BACK} and {UNDO}, then {FINISH}"
    )
