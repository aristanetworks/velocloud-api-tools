import textwrap
from pathlib import Path

from model_edits import EditSite, draft_openers, field_names, static_edits

ROOT = Path(__file__).resolve().parents[3]
SCANNED = (ROOT / "packages/pyvelo/tests", ROOT / "packages/pyvelo-examples/src")
VERDICTS = ROOT / "packages/pyvelo/tests/golden/switch_test_verdicts.txt"


def scan(source: str) -> list[tuple[int, str]]:
    return [(s.line, s.kind) for s in static_edits(textwrap.dedent(source), "t.py")]


def verdicts() -> dict[str, str]:
    lines = VERDICTS.read_text().splitlines()
    rows = [line.partition(" ") for line in lines if line and not line.startswith("#")]
    return {path: verdict for path, _, verdict in rows}


def test_field_names_hold_model_fields_and_their_collections() -> None:
    names, collections = field_names()
    assert {"segments", "outbound", "name", "match"} <= names
    assert {"segments", "outbound"} <= collections
    assert "name" not in collections
    assert collections <= names


def test_each_kind_of_edit_is_found() -> None:
    source = """
        fw.segments[0].outbound[0].name = "Web"
        fw.name += "x"
        del fw.segments[0].outbound[0].match
        fw.segments[0].outbound[1] = rule
        del fw.segments[0].outbound[0]
        fw.segments[0].outbound.append(rule)
        fw.segments.clear()
        ds.segments[0].set_local(1)
        ds.get_or_create_segment(GUEST)
    """
    assert scan(source) == [
        (2, "assign"),
        (3, "assign"),
        (4, "delete"),
        (5, "item"),
        (6, "item"),
        (7, "list"),
        (8, "list"),
        (9, "intent"),
        (10, "intent"),
    ]
    assert static_edits("x.name = 1\n", "a.py") == [EditSite("a.py", 1, "assign")]


def test_an_edit_inside_a_draft_is_not_found() -> None:
    source = """
        def f(raw):
            with edit_one(FirewallData, raw) as (fw, d):
                fw.segments[0].outbound.append(rule)
                rules = fw.segments[0].outbound
                rules.append(rule)
                for seg in fw.segments:
                    seg.outbound.clear()
            rules.clear()

        async def g(client):
            async with client.edit_configuration(target) as draft:
                draft.firewall.segments[0].outbound[0].name = "Web"

        def h():
            with edit() as d:
                d.qos().segments[0].rules.pop()
    """
    assert scan(source) == []


def test_a_draft_opened_through_a_helper_is_a_draft() -> None:
    source = """
        def profile_edit(raw):
            return edit_one(FirewallData, raw, layer="profile")

        def f(raw):
            with profile_edit(raw) as (fw, d):
                fw.name = "Web"
    """
    assert scan(source) == []


def test_a_helper_from_another_file_opens_a_draft_when_named() -> None:
    helper = "def profile_edit(raw):\n    return edit_one(FirewallData, raw)\n"
    source = "with profile_edit(raw) as (fw, d):\n    fw.name = 'a'\n"
    assert [s.line for s in static_edits(source, "t.py")] == [2]
    assert static_edits(source, "t.py", draft_openers(helper)) == []


def test_an_edit_after_another_function_drafts_the_same_name_is_found() -> None:
    source = """
        def f(raw):
            with edit_one(FirewallData, raw) as (fw, d):
                fw.name = "a"

        def g(fw):
            fw.name = "b"
    """
    assert scan(source) == [(7, "assign")]


def test_an_edit_of_self_cls_or_monkeypatch_is_not_found() -> None:
    source = """
        self.name = 1
        cls.segments = []
        monkeypatch.name = 2
        self.segments.append(1)
    """
    assert scan(source) == []


def test_an_edit_of_a_field_no_model_has_is_not_found() -> None:
    source = """
        @dataclass
        class Row:
            not_a_model_field_at_all: int

        row.not_a_model_field_at_all = 2
        row.not_a_model_field_at_all_either.append(1)
        cache.list_of_things[0] = 1
    """
    assert scan(source) == []


def test_a_draft_given_as_a_parameter_is_a_draft() -> None:
    source = """
        def fails(d: Draft) -> None:
            fw = d.unit(FIREWALL, FirewallData, raw)
            fw.syslog_forwarding = True

        def g(d: "Draft"):
            d.unit(FIREWALL, FirewallData, raw).segments.clear()
    """
    assert scan(source) == []


def test_a_write_expected_to_raise_is_not_found() -> None:
    source = """
        with pytest.raises(ViewWriteError):
            held.syslog_forwarding = True
        with pytest.raises(ValueError):
            fw.name = "a"
            save(fw)
    """
    assert scan(source) == [(5, "assign")]


def test_an_object_of_a_class_no_model_is_named_is_not_found() -> None:
    source = """
        def f(capture: Capture, fw: FirewallData) -> None:
            ctx = DiscoveredContext()
            ctx.segments = []
            capture.segments = []
            fw.segments = []
            rule = FirewallOutboundRule(name="a")
            rule.name = "b"
            http = cast("httpx2.AsyncClient", factory())
            http.post = None
            fw2 = cast("FirewallData", raw)
            fw2.segments = []
    """
    assert scan(source) == [(6, "assign"), (8, "assign"), (12, "assign")]


def test_a_module_or_a_dynamic_attribute_is_not_found() -> None:
    source = """
        from pyvelo.engine import layers
        import pyvelo.engine.layers as other

        layers.inherit(named, a)
        other.inherit(named, a)
        getattr(holder, field.attr).set_local(1)
        holder.firewall_enabled.set_local(1)
    """
    assert scan(source) == [(8, "intent")]


def test_an_item_of_an_item_of_a_list_field_is_not_found() -> None:
    source = """
        fake.segments[0]["name"] = "a"
        fake.segments[0].append(1)
        fake.segments[0] = {}
    """
    assert scan(source) == [(4, "item")]


def test_no_attribute_edit_outside_the_files_with_a_verdict() -> None:
    sources = {
        path.relative_to(ROOT).as_posix(): path.read_text()
        for top in SCANNED
        for path in sorted(top.rglob("*.py"))
    }
    openers = frozenset().union(*map(draft_openers, sources.values()))
    found: dict[str, int] = {}
    for name, source in sources.items():
        sites = static_edits(source, name, openers)
        if sites:
            found[name] = len(sites)
    listed = verdicts()
    assert {f: n for f, n in found.items() if f not in listed} == {}
    assert [f for f in listed if not (ROOT / f).is_file()] == []
    assert [
        f
        for f, v in listed.items()
        if not v.startswith(("retire: ", "port: ", "trim: "))
    ] == []
