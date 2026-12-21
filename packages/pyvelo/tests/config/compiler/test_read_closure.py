from dataclasses import replace
from typing import override
from unittest.mock import patch
from uuid import UUID

import pytest
from compiler_readings import CONTRACT, TENANT, RecordedReader
from pyvelo.client.paged import Paged
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.compiler.coverage import Need, covers
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import PageBatch
from pyvelo.config.compiler.observe import ReadBudget, observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.values import Unknown
from pyvelo.core.identity import EdgeId
from pyvelo.core.json import Json, copy_json, is_dict, is_list

_STACK = "edge/getEdgeConfigurationStack"


class _MovingReader(RecordedReader):
    checks: int = 0

    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population == "edges":
            self.checks += 1
            if self.checks % 2 == 0:
                config = batch.rows[0]["configuration"]
                assert is_dict(config)
                parent = config["enterprise"]
                assert is_dict(parent)
                parent["id"] = -1
        return batch


async def test_read_closure() -> None:
    reader = RecordedReader()
    needs = inventory_needs(TENANT)
    stable = await observe(reader, needs + needs)
    assert stable.coverage_complete, stable.issues
    assert reader.fake.count(_STACK) == 3
    assert reader.fake.count("configuration/getConfiguration") == 2
    assert len(stable.inventory.rows("edges")) == 3
    assert len(stable.witnesses) >= 5
    moved = await observe(_MovingReader(), needs)
    assert moved.attempts == 2
    assert not moved.coverage_complete
    assert moved.issues[0].code == "unstable_population"
    assert not moved.coverage


async def test_no_fan_out_for_another_tenant() -> None:
    reader = RecordedReader()
    with pytest.raises(ValueError, match="tenant"):
        await observe(reader, inventory_needs(replace(TENANT, logical_id=UUID(int=9))))
    assert not reader.fake.calls


async def test_unproved_visibility_and_missing_expansions_stay_unknown() -> None:
    for contract in (
        replace(CONTRACT, visible=frozenset()),
        replace(CONTRACT, omitted_refs_empty=False),
        replace(CONTRACT, optional_edge_qos=False),
    ):
        reading = await observe(
            RecordedReader(contract=contract), inventory_needs(TENANT)
        )
        assert not reading.coverage_complete
        assert reading.issues


async def test_failed_stack_read_keeps_other_positive_evidence() -> None:
    reader = RecordedReader()
    reader.fake.fail_next(_STACK)
    reading = await observe(reader, inventory_needs(TENANT))
    assert not reading.coverage_complete
    assert len(reading.inventory.rows("edges")) == 3
    assert reading.issues[0].code == "read_failed"


async def test_full_inventory_subsumes_a_filtered_assignment_read() -> None:
    reader = RecordedReader()
    query = Need(TENANT, "edges", names=frozenset({"selected"}))
    reading = await observe(reader, (query,))
    assert reading.coverage_complete
    assert reader.fake.count("enterprise/getEnterpriseEdgeList") == 2


async def test_unsupported_fields_do_not_certify() -> None:
    reader = RecordedReader()
    unsupported = Need(TENANT, "profiles", fields=frozenset({"entries"}))
    reading = await observe(reader, (unsupported,))
    assert not reading.coverage_complete


async def test_fetch_certifies_only_the_fields_of_the_actual_operation() -> None:
    reader = RecordedReader()
    await reader.establish(TENANT)
    unsupported = Need(TENANT, "edges", fields=frozenset({"entries"}))
    batch = await reader.fetch(unsupported)
    assert not covers(batch.coverage, unsupported)
    assert covers(batch.coverage, Need(TENANT, "edges"))
    with pytest.raises(ValueError, match="population"):
        await reader.fetch(replace(unsupported, parent=EdgeId(1)))


async def test_read_budget_is_shared_by_page_and_module_requests() -> None:
    reader = RecordedReader()
    reader.budget = ReadBudget(5)
    reading = await observe(reader, inventory_needs(TENANT))
    assert len(reader.fake.calls) == 5
    assert reading.issues[0].code == "read_budget_exhausted"
    assert not reading.coverage_complete


class _IncompleteReader(RecordedReader):
    missing: str = ""

    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population == "address_groups" and self.missing == "data":
            del batch.rows[0]["data"]
        if need.population == "services" and batch.rows and self.missing != "data":
            batch.rows[0][self.missing] = (
                [{}] if self.missing == "edgeQOSUsage" else None
            )
        return batch


@pytest.mark.parametrize(
    "missing", ["data", "logicalId", "edgeQOSUsage", "configuration"]
)
async def test_incomplete_group_and_service_evidence_blocks_coverage(
    missing: str,
) -> None:
    reader = _IncompleteReader()
    reader.missing = missing
    reading = await observe(reader, inventory_needs(TENANT))
    assert not reading.coverage_complete


class _ReportingReader(RecordedReader):
    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population == "edges":
            batch.rows[0]["lastContact"] = len(self.fake.calls)
        return batch


async def test_only_assignment_and_identity_changes_invalidate_edge_membership() -> (
    None
):
    reader = _ReportingReader()
    stable = await observe(reader, inventory_needs(TENANT))
    assert stable.coverage_complete
    assert stable.attempts == 1
    reader = RecordedReader()
    next(iter(reader.fake.store.edges.values()))["modelNumber"] = "unsupported"
    unknown = await observe(reader, inventory_needs(TENANT))
    assert unknown.coverage_complete
    assert unknown.identities
    graph = decode(unknown, unknown.identities)
    assert Unknown("unknown family") in graph.facts.values()
    next(iter(reader.fake.store.edges.values()))["modelNumber"] = "EDGE510"
    known = await observe(reader, inventory_needs(TENANT))
    assert known.identities
    assert all(e.device_family is not None for e in known.identities.edges.identities())


class _ReplacedParent(RecordedReader):
    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population == "stacks":
            batch.rows[1]["logicalId"] = str(UUID(int=123))
        return batch


async def test_reusing_a_parent_id_does_not_certify_the_old_assignment() -> None:
    reading = await observe(_ReplacedParent(), inventory_needs(TENANT))
    assert not reading.coverage_complete
    assert reading.issues[0].code == "unstable_population"


class _WrongUsage(RecordedReader):
    wrong_segment: bool = False

    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population == "services" and batch.rows:
            usages = batch.rows[0]["configuration"]
            assert is_list(usages)
            usage = usages[0]
            assert is_dict(usage)
            if self.wrong_segment:
                usage["segmentObjectId"] = 999999
            else:
                config = usage["id"]
                assert isinstance(config, int)
                usage["moduleId"] = self.fake.store.module_row(config, "firewall")["id"]
        return batch


@pytest.mark.parametrize("wrong_segment", [True, False])
async def test_service_usage_needs_a_known_segment_and_a_compatible_module(
    *, wrong_segment: bool
) -> None:
    reader = _WrongUsage()
    reader.wrong_segment = wrong_segment
    reading = await observe(reader, inventory_needs(TENANT))
    assert not reading.coverage_complete


async def test_null_firewall_associations_require_an_explicit_response_contract() -> (
    None
):
    reader = RecordedReader()
    own = next(iter(reader.fake.store.stacks.values())).edge
    reader.fake.store.module_row(own, "firewall")["refs"] = None
    held = await observe(reader, inventory_needs(TENANT))
    assert not held.coverage_complete
    reader.capabilities = replace(CONTRACT, null_firewall_refs_empty=True)
    complete = await observe(reader, inventory_needs(TENANT))
    assert complete.coverage_complete


class _StackReader(RecordedReader):
    change: str = "copy"

    @override
    async def fetch(self, need: Need) -> PageBatch:
        batch = await super().fetch(need)
        if need.population not in ("modules", "stacks"):
            return batch
        if self.change == "missing":
            if need.population == "stacks":
                own = batch.rows[0]
                own["modules"] = [
                    m for m in rows_at(own, "modules") if m["name"] != "firewall"
                ]
            return batch
        direct = need.population == "modules"
        rows = batch.rows if direct else rows_at(batch.rows[1], "modules")
        module = next(m for m in rows if m["name"] == "deviceSettings")
        module["refs"] = {
            "example": {
                "ref": "example",
                "moduleId": module["id"],
                "configurationId": module["configurationId"],
                "type": "example",
                "enterpriseObjectId": 7,
                "id": 10 if direct else 11,
                "data": {"value": direct},
            }
        }
        if not direct and self.change == "target":
            as_object(as_object(module["refs"])["example"])["enterpriseObjectId"] = 8
        return batch


async def test_stack_comparison_pins_associations_but_ignores_refreshed_copies() -> (
    None
):
    reader = _StackReader()
    assert (await observe(reader, inventory_needs(TENANT))).coverage_complete
    reader.change = "target"
    changed = await observe(reader, inventory_needs(TENANT))
    assert not changed.coverage_complete
    assert changed.issues[0].code == "unstable_population"


async def test_missing_local_firewall_needs_explicit_inheritance_evidence() -> None:
    reader = _StackReader()
    reader.change = "missing"
    assert not (await observe(reader, inventory_needs(TENANT))).coverage_complete
    reader.capabilities = replace(CONTRACT, optional_edge_firewall=True)
    assert (await observe(reader, inventory_needs(TENANT))).coverage_complete


async def test_pages_and_retries_spend_one_bounded_allowance_per_read() -> None:
    reader = RecordedReader()
    needs = inventory_needs(TENANT)
    full = await observe(reader, needs)
    rows = full.inventory.rows("edges")
    changed = copy_json(rows[0])
    changed["name"] = "Different"

    def pages() -> tuple[Paged[dict[str, Json]], ...]:
        return (
            Paged.from_pages((rows[:1], rows[1:])),
            Paged.from_pages(((changed, *rows[1:]),)),
            Paged.from_pages((rows,)),
            Paged.from_pages((rows[:1], rows[1:2], rows[2:])),
        )

    start = len(reader.fake.calls)
    reader.budget = ReadBudget(40)
    with patch.object(
        reader.client, "get_enterprise_edge_list_rows", side_effect=pages()
    ):
        complete = await observe(reader, needs)
    assert complete.coverage_complete
    assert complete.attempts == 2
    assert reader.budget.admitted == 40
    assert len(reader.fake.calls) - start == 33
    reader.budget = ReadBudget(39)
    with patch.object(
        reader.client, "get_enterprise_edge_list_rows", side_effect=pages()
    ):
        short = await observe(reader, needs)
    assert reader.budget.admitted == 39
    assert not short.coverage_complete
    assert any(i.code == "read_budget_exhausted" for i in short.issues)
    assert (await observe(reader, needs)).coverage_complete
    assert reader.budget.admitted == 21
    reader.budget = ReadBudget(100, max_pages=1)
    with patch.object(
        reader.client, "get_enterprise_edge_list_rows", side_effect=pages()
    ):
        partial = await observe(reader, needs)
    assert not partial.coverage_complete
    assert not partial.coverage
