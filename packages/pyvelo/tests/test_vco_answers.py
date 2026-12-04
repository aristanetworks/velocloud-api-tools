from importlib.resources import files
from typing import Any, Literal

import pytest
from pyvelo.client.exceptions import PRECONDITION_FAILED
from pyvelo.client.models.configuration.device_settings.segment import SegmentEcmp
from pyvelo.engine.annotations import Default
from pyvelo.engine.check import check
from pyvelo.engine.diff import diff
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.legacy import context_default
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of
from pyvelo.testing import ModuleStore, RpcError
from pyvelo.testing.answers import (
    ANSWERS,
    ANY,
    ERRORS,
    ErrorAnswer,
    Rewrite,
    stored_as,
)

GLOBAL: dict[str, Json] = {"segment": {"segmentId": 0, "name": "Global Segment"}}
BASES: dict[str, dict[str, Json]] = {
    "deviceSettings": {"segments": [GLOBAL]},
    "firewall": {"services": {}},
}
UPDATE = "configuration/updateConfigurationModule"
INSERT = "configuration/insertConfigurationModule"
EDGE_CONFIG = 1
PROFILE_CONFIG = 2
EDGE_DS = 11
PROFILE_DS = 12
(ECMP,) = (r for r in ANSWERS if r.path == "segments[].ecmp")


def _steps(path: str) -> list[str]:
    out: list[str] = []
    for part in path.split("."):
        name = part.removesuffix("[]")
        out.append(name)
        if part.endswith("[]"):
            out.append("[]")
    return out


def _put(value: Json, steps: list[str], put: Value) -> None:
    head, rest = steps[0], steps[1:]
    if head == "[]":
        assert is_list(value)
        for item in value:
            _put(item, rest, put)
        return
    assert is_dict(value)
    if rest:
        _put(value.setdefault(head, {}), rest, put)
    elif isinstance(put, Absent):
        _ = value.pop(head, None)
    else:
        value[head] = copy_json(put)


def _sent_document(rewrite: Rewrite) -> Json:
    document: Json = copy_json(BASES[rewrite.module])
    sent = ABSENT if rewrite.sent == ANY else rewrite.sent
    _put(document, _steps(rewrite.path), sent)
    return document


@pytest.mark.parametrize("rewrite", ANSWERS, ids=lambda r: f"{r.module}:{r.path}")
def test_every_rewrite_is_covered_by_a_normalizer(rewrite: Rewrite) -> None:
    root = schema_of(MODULE_ROOTS[rewrite.module])
    scope = Scope(rewrite.layer or "profile", rewrite.module)
    sent = _sent_document(rewrite)
    stored = stored_as(rewrite.module, scope.layer, sent, rewrite.on or "update")
    assert stored != sent
    edits = diff(root, stored, sent, scope, "exact")
    assert edits
    found = check(root, edits, sent, stored, scope)
    assert found.lost == ()
    assert found.server == ()
    assert len(found.held) + len(found.left_out) == len(edits)


def _whole_module(rewrite: Rewrite, value: Value) -> bool:
    return not rewrite.path and not isinstance(value, Absent)


def test_the_answers_stay_small() -> None:
    text = files("pyvelo.testing").joinpath("vco_answers.json").read_bytes()
    assert len(text) <= 64 * 1024
    assert len(ANSWERS) + len(ERRORS) <= 200
    for rewrite in ANSWERS:
        for value in (rewrite.sent, rewrite.stored):
            assert not _whole_module(rewrite, value)
            assert not (is_list(value) and len(value) > 1)
        assert rewrite.source.startswith(("recorded ", "stated by "))


def _declared(obj: Object) -> dict[str, Json]:
    out: dict[str, Json] = {}
    for field in obj.fields:
        on_profile = context_default(field, "profile")
        default = field.annotation(Default)
        if isinstance(on_profile, Absent):
            continue
        if default is not None:
            out[field.wire] = default.json
        else:
            assert isinstance(field.node, Object)
            out[field.wire] = _declared(field.node)
    return out


def test_the_recorded_ecmp_is_the_declared_profile_default() -> None:
    assert (
        Rewrite(
            module="deviceSettings",
            layer="profile",
            path="segments[].ecmp",
            sent=ABSENT,
            stored=_declared(schema_of(SegmentEcmp)),
            source="recorded 2026-12-04",
        )
        == ECMP
    )


def _store() -> ModuleStore:
    store = ModuleStore(conditional_check=True)
    store.add_configuration({"id": EDGE_CONFIG, "name": "Edge Specific Profile"})
    store.add_configuration({"id": PROFILE_CONFIG, "name": "Profile"})
    store.add_stack(EDGE_CONFIG, PROFILE_CONFIG, edge_id=7)
    for module_id, config in ((EDGE_DS, EDGE_CONFIG), (PROFILE_DS, PROFILE_CONFIG)):
        store.rows[module_id] = {
            "id": module_id,
            "name": "deviceSettings",
            "configurationId": config,
            "version": "1",
            "data": {"segments": []},
        }
    return store


def _ecmp_of(row: dict[str, Any]) -> object:
    (segment,) = row["data"]["segments"]
    return segment.get("ecmp", ABSENT)


@pytest.mark.parametrize(
    ("module_id", "expected"),
    [(PROFILE_DS, ECMP.stored), (EDGE_DS, ABSENT)],
)
def test_the_store_keeps_what_the_vco_would_store(
    module_id: int, expected: Value
) -> None:
    store = _store()
    data = {"segments": [copy_json(GLOBAL)]}
    _ = store.handle(UPDATE, {"id": module_id, "_update": {"data": data}})
    assert _ecmp_of(store.rows[module_id]) == expected
    assert data == {"segments": [GLOBAL]}


@pytest.mark.parametrize(
    ("config", "expected"),
    [(PROFILE_CONFIG, ECMP.stored), (EDGE_CONFIG, ABSENT)],
)
def test_an_inserted_module_is_kept_as_the_vco_would_keep_it(
    config: int, expected: Value
) -> None:
    store = _store()
    data = {"segments": [copy_json(GLOBAL)]}
    answer = store.handle(
        INSERT, {"configurationId": config, "name": "deviceSettings", "data": data}
    )
    assert isinstance(answer, dict)
    row = store.rows[answer["id"]]
    assert _ecmp_of(row) == expected


def _without_prose(data: object) -> object:
    if not isinstance(data, dict):
        return data
    entries = data.get("error")
    if not isinstance(entries, list):
        return data
    return {
        **data,
        "error": [
            {k: v for k, v in entry.items() if k != "message"} for entry in entries
        ],
    }


def _answer(error: RpcError) -> Json:
    return {
        "code": error.code,
        "message": error.message,
        "data": _without_prose(error.data),  # pyright: ignore[reportReturnType]
    }


def _recorded(condition: str) -> ErrorAnswer:
    (found,) = (e for e in ERRORS if e.condition == condition)
    return found


@pytest.mark.parametrize(
    ("condition", "params"),
    [
        ("stale version", {"id": PROFILE_DS, "version": "0", "_update": {"data": {}}}),
        ("module not found", {"id": 99, "_update": {"data": {}}}),
        ("missing key", {"id": PROFILE_DS, "_update": {}}),
    ],
)
def test_an_error_answer_is_the_one_recorded(
    condition: str, params: dict[str, Any]
) -> None:
    recorded = _recorded(condition)
    assert recorded.method == UPDATE
    assert recorded.source == "store, before recording"
    with pytest.raises(RpcError) as raised:
        _ = _store().handle(UPDATE, params)
    assert _answer(raised.value) == recorded.answer


def test_a_stale_version_is_the_precondition_the_client_reads() -> None:
    answer = _recorded("stale version").answer
    assert is_dict(answer)
    data = answer["data"]
    assert is_dict(data)
    assert data["error"] == [
        {"code": PRECONDITION_FAILED, "path": "configuration.updateConfigurationModule"}
    ]


ICMP: dict[str, Json] = {"enabled": True, "allowSelectedIp": []}


def _icmp_stored(
    write: Literal["insert", "update"], sent: dict[str, Json] = ICMP
) -> dict[str, Json]:
    stored = stored_as("firewall", "edge", {"services": {"icmp": sent}}, write)
    assert is_dict(stored)
    services = stored["services"]
    assert is_dict(services)
    icmp = services["icmp"]
    assert is_dict(icmp)
    return icmp


def test_an_edge_firewalls_icmp_service_gets_a_new_rule_id_on_each_insert() -> None:
    first, second = _icmp_stored("insert"), _icmp_stored("insert")
    assert {**first, "ruleLogicalId": None} == {**ICMP, "ruleLogicalId": None}
    assert isinstance(first["ruleLogicalId"], str)
    assert first["ruleLogicalId"] != second["ruleLogicalId"]


@pytest.mark.parametrize(
    "sent",
    [
        {"enabled": False},
        {"enabled": True, "allowSelectedIp": ["10.0.0.1"]},
        {**ICMP, "ruleLogicalId": "11111111-1111-4111-9111-111111111111"},
    ],
)
def test_any_icmp_service_sent_on_an_insert_gets_a_new_rule_id(
    sent: dict[str, Json],
) -> None:
    stored = _icmp_stored("insert", sent)
    assert {**stored, "ruleLogicalId": None} == {**sent, "ruleLogicalId": None}
    assert isinstance(stored["ruleLogicalId"], str)
    assert stored["ruleLogicalId"] != sent.get("ruleLogicalId")


def test_an_edge_firewalls_icmp_service_is_stored_as_sent_on_an_update() -> None:
    assert _icmp_stored("update") == ICMP
