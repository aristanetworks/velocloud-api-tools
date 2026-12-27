import pytest
from pydantic import MISSING
from pyvelo.client.endpoints import Group
from pyvelo.client.groups.edge import EdgeGroup
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.edge import GetEdge
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList
from pyvelo.testing.operations import (
    StubCountedRead,
    StubGroups,
    StubPagedRead,
    _StubGroup,  # pyright: ignore[reportPrivateUsage]
    stub,
)


def test_a_stub_builds_the_declared_request_from_fields() -> None:
    read = stub(EdgeGroup.get_edge, lambda request, **_: request)
    assert read(id_=7) == GetEdge(id_=7)


def test_a_stub_passes_its_choices_to_the_handler() -> None:
    read = stub(EdgeGroup.get_edge, lambda _request, **choices: choices)
    assert read.where(sort="name")(id_=7) == {"sort": "name"}


def test_a_paged_stub_resumes_from_the_link_in_the_request() -> None:
    read = stub(
        EnterpriseGroup.get_enterprise_edge_list,
        lambda request, **_: request.next_page_link,
    )
    assert isinstance(read, StubPagedRead)
    assert read(enterprise_id=1) is MISSING
    assert read.resume("p0")(enterprise_id=1) == "p0"


async def test_a_counted_stub_counts_the_items_its_handler_reads() -> None:
    def three(_request: GetEnterpriseEdgeList) -> Paged[int]:
        return Paged.from_pages([[1, 2], [3]])

    read = stub(EnterpriseGroup.get_enterprise_edge_list, three)
    assert isinstance(read, StubCountedRead)
    assert await read.count(enterprise_id=1) == 3


class _SameNameGroup(Group):
    async def insert_configuration_module(self) -> None: ...


def test_a_handler_named_for_two_groups_is_refused() -> None:
    with pytest.raises(TypeError, match="ConfigurationGroup and _SameNameGroup"):

        class _TwoGroups(StubGroups):  # pyright: ignore[reportUnusedClass]  # made only to be refused
            edge: _StubGroup[_SameNameGroup] = _StubGroup(_SameNameGroup)  # pyright: ignore[reportPrivateUsage]  # the edge group is not exposed by default

            def insert_configuration_module(self) -> None: ...
