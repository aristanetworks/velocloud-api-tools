import asyncio
from typing import Any

import pytest
from fake_vco import STACK
from lab_vco import LabVco
from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.manage.observe import ObserveError, read_edge
from pyvelo.view import open_tenant
from view_helpers import LONGEST, READ_AT, STAGE, lab, opened, with_edges

PROFILE = "configuration/getConfiguration"
OUTLINE = """\
tenant example  release 7.0.1.2  read 22:57:10 UTC
profile ut1-hub  1 edge
  edge ut1-hub-1  edge6X0
profile ut1-spoke  2 edges
  edge ut1-spoke-1  edge6X0
  edge ut1-spoke-2  edge6X0"""


async def test_the_outline_lists_edges_under_their_profile_in_nine_calls() -> None:
    vco = lab()
    view = await opened(vco)
    answer = await view.outline()
    assert (answer.text, answer.truncated, answer.unseen) == (OUTLINE, False, ())
    assert len(vco.calls) == 9
    assert vco.count(STACK) == vco.count(PROFILE) == 0


async def test_one_edge_adds_one_call_and_asking_again_adds_none() -> None:
    vco = lab()
    view = await opened(vco)
    first = await view.edge("ut1-spoke-2")
    assert "profile=ut1-spoke" in first.text
    assert len(vco.calls) == 10
    assert await view.edge("ut1-spoke-2") == first
    assert len(vco.calls) == 10


async def test_one_profile_adds_one_call_and_asking_again_adds_none() -> None:
    vco = lab()
    view = await opened(vco)
    first = await view.profile("ut1-spoke")
    assert "interfaces 10" in first.text
    assert await view.profile("ut1-spoke") == first
    assert len(vco.calls) == 10


async def test_two_questions_at_once_about_one_edge_read_it_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def slowly(*given: Any) -> Any:
        await asyncio.sleep(0.001)
        return await read_edge(*given)

    monkeypatch.setattr("pyvelo.view.tenant.read_edge", slowly)
    vco = lab()
    view = await opened(vco)
    first, second = await asyncio.gather(
        view.edge("ut1-spoke-2"), view.edge("ut1-spoke-2", "vlans")
    )
    assert "ut1-spoke-2" in first.text
    assert "corp" in second.text
    assert vco.count(STACK) == 1


async def test_a_view_does_not_show_the_rows_it_was_listed_from() -> None:
    view = await opened(lab())
    assert "ut1-spoke-2" not in repr(view)
    assert [name for name in vars(view) if not name.startswith("_")] == []


async def test_a_client_that_can_write_is_refused_before_any_call() -> None:
    vco = lab()
    with pytest.raises(ValueError, match="read_only=True"):
        await open_tenant(vco.client(read_only=False))
    assert vco.calls == []


async def test_a_given_enterprise_is_read_by_its_id() -> None:
    vco = lab()
    await open_tenant(vco.client(), 1, clock=lambda: READ_AT)
    method, params = vco.calls[0]
    assert (method, params["enterpriseId"]) == ("enterprise/getEnterprise", 1)


async def test_a_failed_list_is_an_error() -> None:
    vco = lab()
    vco.failing.add(("enterprise/getEnterpriseEdgeList", None))
    with pytest.raises(ObserveError, match="the edge list"):
        await opened(vco)


async def test_a_failed_edge_is_unseen_and_the_rest_still_read() -> None:
    vco = lab()
    vco.failing.add((STACK, 7591))
    view = await opened(vco)
    [failed] = (await view.edge("ut1-spoke-1")).unseen
    assert (failed.where, failed.kind) == ("edge ut1-spoke-1", "failed")
    assert "simulated failure" in failed.reason
    assert "interfaces 10" in (await view.edge("ut1-spoke-2")).text
    vco.failing.clear()
    assert "interfaces 10" in (await view.edge("ut1-spoke-1")).text


async def test_three_hundred_edges_are_counted_and_fit() -> None:
    view = await opened(with_edges(lab(), 300))
    answer = await view.outline()
    assert len(answer.text) <= LONGEST
    assert "profile ut1-spoke  302 edges" in answer.text
    assert "store-" not in answer.text
    assert "303 edges; give match to list some" in answer.text


async def test_a_match_lists_the_edges_that_hold_it() -> None:
    view = await opened(with_edges(lab(), 300))
    answer = await view.outline(match="STORE-01")
    edges = [line for line in answer.text.splitlines() if line.startswith("  edge")]
    assert edges == [f"  edge store-01{n}  edge6X0" for n in range(10)]
    assert "ut1-hub" not in answer.text


async def test_a_match_with_many_edges_is_cut_and_continues() -> None:
    view = await opened(with_edges(lab(), 300))
    found: list[str] = []
    offset, answers = 0, 0
    while True:
        answer = await view.outline(match="store", offset=offset)
        assert len(answer.text) <= LONGEST
        lines = answer.text.splitlines()
        found += [line for line in lines if line.startswith("  edge")]
        answers += 1
        if not answer.truncated:
            break
        assert "of 300 entries. Next: match=store offset=" in lines[-1]
        offset = int(lines[-1].rpartition("=")[2])
    assert len(found) == len(set(found)) == 300
    assert answers < 5


async def test_a_match_nothing_holds_says_so() -> None:
    answer = await (await opened(lab())).outline(match="dallas")
    assert "no edge or profile name holds dallas" in answer.text


async def test_edges_without_a_listed_profile_are_said_to_have_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(LabVco, "_with_configuration", lambda _, entry: entry["record"])
    answer = await (await opened(LabVco(STAGE))).outline()
    assert "profile not given by the edge list  3 edges" in answer.text


async def test_the_edge_list_is_asked_for_its_profiles_once() -> None:
    vco = lab()
    await opened(vco)
    [params] = [p for m, p in vco.calls if m == "enterprise/getEnterpriseEdgeList"]
    assert params["with"] == [
        GetEnterpriseEdgeListWith.LICENSES,
        GetEnterpriseEdgeListWith.CONFIGURATION,
    ]
