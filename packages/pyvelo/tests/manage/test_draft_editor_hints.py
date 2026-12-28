import re
from collections.abc import Iterator
from ipaddress import IPv4Address, IPv4Network
from typing import Final, Literal, NamedTuple, cast, get_args, get_origin

import pytest
from language_server import Editor
from pydantic import BaseModel, TypeAdapter
from pydantic.fields import FieldInfo
from pyvelo.manage.flatten import unwrap
from pyvelo.manage.model import AddressGroup, ServiceGroup
from pyvelo.manage.model.edge import Bgp, FilterRule, Neighbor
from pyvelo.manage.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyAction,
    PolicyMatch,
    PolicyRoutes,
    Steering,
)
from pyvelo.manage.model.profile import (
    LIFTED,
    CloudSecurity,
    FirewallMatch,
    FirewallRule,
    Vpn,
)

_HEAD: Final = """\
from pyvelo.manage.draft import (
    AddressGroupHandle, Draft, EdgeHandle, ProfileHandle, ServiceGroupHandle
)


async def edit(
    draft: Draft,
    branch: ProfileHandle,
    edge: EdgeHandle,
    guests: AddressGroupHandle,
    services: ServiceGroupHandle,
    names: list[str],
) -> None:
    """
_NAMED: Final = {
    "add_after",
    "add_before",
    "add_first",
    "add_last",
    "names",
    "remove",
    "unreadable",
}
_PROFILE: Final = {
    "business_policy",
    "cloud_security",
    "default_rules",
    "firewall",
    "vpn",
}
_DRAFT: Final = {
    "address_group",
    "apply",
    "close",
    "edge",
    "new_address_group",
    "new_service_group",
    "plan",
    "profile",
    "service_group",
}
_BY_NAME: Final = {"add", "items", "names", "remove"}
_BY_POSITION: Final = {"add_first", "add_last", "remove"}
_RULE: Final = 'branch.firewall["block-guest"]'
_POLICY_RULE: Final = 'branch.business_policy["web"]'
_DEFAULT_RULE: Final = 'branch.default_rules["Default-Any-Other"]'
_NEIGHBOR: Final = 'edge.bgp.neighbors["192.0.2.1"]'
_FILTER_RULE: Final = 'edge.bgp.filters["corp"][0]'
_GROUP: Final = frozenset({"add", "remove", "used_by", "delete"})
_FILE_ONLY: Final = frozenset({"kind", "version", "renamed_from"})
_TEXT_TYPES: Final[tuple[object, ...]] = (IPv4Address, IPv4Network)


class _Place(NamedTuple):
    handle: str
    models: tuple[type[BaseModel], ...]
    methods: frozenset[str] = frozenset()
    left_out: frozenset[str] = frozenset()

    def settings(self) -> Iterator[tuple[str, FieldInfo]]:
        for model in self.models:
            for name, info in model.model_fields.items():
                if name not in self.left_out:
                    yield name, info


_PLACES: Final = (
    _Place(
        _RULE,
        (FirewallRule, FirewallMatch),
        methods=frozenset({"position"}),
        left_out=frozenset(LIFTED[FirewallRule]),
    ),
    _Place(
        _POLICY_RULE,
        (BusinessPolicyRule, PolicyMatch, PolicyAction),
        methods=frozenset({"position"}),
        left_out=frozenset(LIFTED[BusinessPolicyRule]),
    ),
    _Place(f"{_POLICY_RULE}.routes", (PolicyRoutes,)),
    _Place(f"{_POLICY_RULE}.steering", (Steering,)),
    _Place(_DEFAULT_RULE, (DefaultRuleAction,)),
    _Place("branch.vpn", (Vpn,), methods=frozenset({"is_on", "turn_off"})),
    _Place(
        "branch.cloud_security",
        (CloudSecurity,),
        methods=frozenset({"is_on", "turn_off"}),
        left_out=frozenset({"deployment"}),
    ),
    _Place("edge.bgp", (Bgp,), methods=frozenset({"is_on", "turn_off"})),
    _Place(_NEIGHBOR, (Neighbor,)),
    _Place(_FILTER_RULE, (FilterRule,)),
    _Place("guests", (AddressGroup,), _GROUP, _FILE_ONLY),
    _Place("services", (ServiceGroup,), _GROUP, _FILE_ONLY),
)
_SETTINGS: Final = [
    (place.handle, name, info) for place in _PLACES for name, info in place.settings()
]


def _choices(info: FieldInfo) -> list[str]:
    core, _ = unwrap(info.annotation)
    return list(get_args(core)) if get_origin(core) is Literal else []


def _described(info: FieldInfo) -> str:
    assert info.description is not None
    text = info.description.removesuffix("; absent: none.")
    text = text.removesuffix(".").replace("absent", "None") + "."
    return text[0].upper() + text[1:]


def _takes_text(info: FieldInfo) -> bool:
    core, _ = unwrap(info.annotation)
    if get_origin(core) in {dict, tuple}:
        return False
    members = get_args(core) or (core,)
    held = [unwrap(member)[0] for member in members]
    return any(kind is known for kind in held for known in _TEXT_TYPES)


@pytest.fixture(scope="module")
def editor(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Editor]:
    with Editor(tmp_path_factory.mktemp("editor"), _HEAD) as started:
        yield started


@pytest.mark.parametrize("place", _PLACES, ids=lambda p: p.models[0].__name__)
def test_a_handle_offers_its_settings_and_nothing_else(
    editor: Editor, place: _Place
) -> None:
    settings = {name for name, _ in place.settings()}
    assert set(editor.offered(f"{place.handle}.|")) == settings | place.methods


@pytest.mark.parametrize(
    ("handle", "methods"),
    [
        ("branch.firewall", _NAMED),
        ("branch.business_policy", _NAMED),
        ("branch.default_rules", {"items", "names"}),
        ("edge.bgp.neighbors", _BY_NAME),
        ("edge.bgp.filters", _BY_NAME),
        ('edge.bgp.filters["corp"]', _BY_POSITION),
        ("branch", _PROFILE | {"segment"}),
        ("edge", {"bgp", "segment"}),
        ('branch.segment("Global Segment")', _PROFILE),
        ('edge.segment("Global Segment")', {"bgp"}),
        ("draft", _DRAFT),
    ],
)
def test_a_group_of_settings_offers_only_its_methods(
    editor: Editor, handle: str, methods: set[str]
) -> None:
    offered = {n for n in editor.offered(f"{handle}.|") if not n.startswith("_")}
    assert offered == methods


@pytest.mark.parametrize(("handle", "name", "info"), _SETTINGS)
def test_hover_shows_a_settings_type_and_description(
    editor: Editor, handle: str, name: str, info: FieldInfo
) -> None:
    shown = editor.hover(f"{handle}.{name[:1]}|{name[1:]}")
    declared, _, description = shown.partition("\n\n")
    assert " ".join(description.split()) == _described(info)
    assert not re.search(r"\b(Any|Unknown|object)\b", declared), declared
    assert ": " in declared


@pytest.mark.parametrize(
    ("handle", "name", "info"), [s for s in _SETTINGS if _choices(s[2])]
)
def test_a_closed_setting_offers_exactly_its_choices(
    editor: Editor, handle: str, name: str, info: FieldInfo
) -> None:
    expected = {f'"{choice}"' for choice in _choices(info)}
    assert set(editor.offered(f'{handle}.{name} = "|"')) == expected


@pytest.mark.parametrize(
    ("handle", "name", "info"), [s for s in _SETTINGS if _takes_text(s[2])]
)
def test_a_setting_that_takes_text_gives_an_example_it_accepts(
    handle: str, name: str, info: FieldInfo
) -> None:
    example = re.search(r"such as ([^\s,;]+?)[.,;]?(?:\s|$)", info.description or "")
    assert example is not None, f"{handle}.{name}: {info.description}"
    # An annotation read from a model at run time has no static type.
    adapter = TypeAdapter(cast("type[object]", info.annotation))
    assert adapter.validate_python(example[1]) is not None


_POLICY_MODELS: Final = (BusinessPolicyRule, PolicyMatch, PolicyAction)
_ADDS: Final = [
    ('branch.business_policy.add_first("a", ', _POLICY_MODELS),
    ('branch.business_policy.add_after("b", "a", ', _POLICY_MODELS),
    ('branch.firewall.add_first("a", ', (FirewallRule, FirewallMatch)),
    ('branch.firewall.add_last("a", ', (FirewallRule, FirewallMatch)),
    ('branch.firewall.add_before("b", "a", ', (FirewallRule, FirewallMatch)),
    ('branch.firewall.add_after("b", "a", ', (FirewallRule, FirewallMatch)),
    ('edge.bgp.neighbors.add("192.0.2.1", ', (Neighbor,)),
    ('edge.bgp.filters["corp"].add_last(', (FilterRule,)),
    ("guests.add(", (AddressGroup,)),
    ("guests.remove(", (AddressGroup,)),
    ("services.add(", (ServiceGroup,)),
    ("services.remove(", (ServiceGroup,)),
    ('draft.new_address_group("a", ', (AddressGroup,)),
    ('draft.new_service_group("a", ', (ServiceGroup,)),
]


@pytest.mark.parametrize(("call", "models"), _ADDS)
def test_adding_explains_each_setting(
    editor: Editor, call: str, models: tuple[type[BaseModel], ...]
) -> None:
    offered = set(editor.offered(f"{call}|)"))
    parameters, text = editor.signature(f"{call}|)")
    types = {p.partition(":")[0]: p for p in parameters}
    fields = {n: i for m in models for n, i in m.model_fields.items()}
    for name in fields.keys() - {"name", *_FILE_ONLY, *LIFTED.get(models[0], ())}:
        assert f"{name}=" in offered
        assert ": " in types[name]
        assert not re.search(r"\b(Any|Unknown|object)\b", types[name])
        assert f"{name}: {_described(fields[name])}" in " ".join(text.split())


@pytest.mark.parametrize(
    ("line", "choices"),
    [
        ('branch.firewall.add_first("a", action="|")', {"allow", "deny"}),
        (
            'branch.business_policy.add_last("a", priority="|")',
            {"high", "normal", "low"},
        ),
        (
            'branch.business_policy.add_last("a", routes={"internet": "|"})',
            {"multi-path", "direct", "backhaul"},
        ),
        ('branch.default_rules["|"]', set(get_args(DefaultRuleName.__value__))),
        (f'{_RULE}.source = {{"|"}}', {"address_group", "service_group"}),
        (f'{_RULE}.source_ports = {{"|"}}', {"low", "high"}),
        ('services.add(tcp=[{"|"}])', {"low", "high"}),
        ('services.add(icmp=[{"|"}])', {"type", "code"}),
    ],
)
def test_choices_are_offered_inside_a_call_and_a_mapping(
    editor: Editor, line: str, choices: set[str]
) -> None:
    assert set(editor.offered(line)) == {f'"{choice}"' for choice in choices}


@pytest.mark.parametrize(
    "line",
    [
        f'{_RULE}.acton = "deny"',
        f'{_RULE}.action = "alow"',
        f"{_RULE}.source = 5",
        f'{_RULE}.source = {{"adress_group": "guests"}}',
        'branch.firewall.add_first("a", action="alow")',
        'branch.firewall.add_first("a")',
        'edge.bgp.local_as = "65001"',
        f'{_NEIGHBOR}.inbound = "corp"',
        'edge.bgp.neighbors.add("192.0.2.1")',
        "edge.bgp = None",
        "branch.cloud_security.service = None",
        'branch.cloud_security = "zscaler-dc"',
        'branch.vpn.hubs = "DC-East"',
        'branch.vpn.conditional_backhaul = "on"',
        'branch.vpn.hub = ["DC-East"]',
        f'{_POLICY_RULE}.priority = "hihg"',
        f'{_POLICY_RULE}.routes = "direct"',
        f'{_POLICY_RULE}.routes.internet = "drect"',
        f'{_POLICY_RULE}.routes.internt = "direct"',
        'branch.business_policy.add_last("a", routes={"internt": "direct"})',
        'branch.default_rules["Default-Other"].priority = "low"',
        'branch.default_rules.remove("Default-Any-Other")',
        'guests.name = "visitors"',
        'draft.new_address_group(prefixes=["10.30.0.0/16"])',
        'draft.new_address_group("a", ["10.30.0.0/16"])',
        'draft.new_service_group("a", tcp=443)',
        'draft.new_service_group("a", ports=[443])',
        "guests.delete(5)",
        "guests.used_by().uses",
        "guests.prefixes = 5",
        "guests.prefixes = [5]",
        'guests.domains = "login.example.com"',
        'guests.add(prefixes="10.30.0.0/16")',
        'guests.add(prefix=["10.30.0.0/16"])',
        'guests.add(["10.30.0.0/16"])',
        "guests.remove(domains=[5])",
        "services.add(tcp=443)",
        'services.add(tcp=["443"])',
        'services.add(tcp=[{"low": 80, "hihg": 90}])',
        'services.remove(icmp=[{"tpye": 8}])',
    ],
)
def test_wrong_code_is_marked(editor: Editor, line: str) -> None:
    assert editor.problems(line)


def test_code_as_a_user_writes_it_is_clean(editor: Editor) -> None:
    lines = f"""\
branch.firewall.add_first("block-guest", action="deny", source="10.20.0.0/16")
    rule = branch.firewall["block-guest"]
    rule.action = "allow"
    rule.source = {{"address_group": "guests"}}
    rule.destination_ports = {{"low": 8000, "high": 8100}}
    rule.destination_ports = 443
    rule.source = None
    web = branch.business_policy.add_last(
        "web", priority="high", category="Web", routes={{"internet": "direct"}}
    )
    web.routes.internet = "backhaul"
    web.backhaul_hubs = ["DC-East"]
    web.steering.loss_pct = 0.5
    web.position = 1
    {_DEFAULT_RULE}.priority = "low"
    branch.vpn.hubs = ["DC-East", "DC-West"]
    branch.vpn.hubs = (*branch.vpn.hubs, "DC-North")
    branch.vpn.backhaul = ["DC-East"]
    branch.vpn.conditional_backhaul = True
    if branch.vpn.is_on:
        branch.vpn.turn_off()
    branch.cloud_security.service = "zscaler-dc"
    branch.cloud_security.turn_off()
    guest = branch.segment("Guest")
    guest.firewall.add_first(
        "block-dns", action="deny", protocol="udp", destination_ports=53
    )
    edge.bgp.local_as = 65001
    {_NEIGHBOR}.remote_as = 65200
    {_NEIGHBOR}.inbound = ["corp"]
    edge.bgp.filters.add("corp").add_last(prefix="10.0.0.0/8", action="permit")
    print([each.name for each in branch.firewall], edge.bgp.neighbors.items())
    guests = await draft.address_group("guests")
    guests.add(prefixes=["10.30.0.0/16"], domains=["login.example.com"])
    guests.add(prefixes=names)
    guests.remove(prefixes=guests.prefixes)
    guests.remove(prefixes=[p for p in guests.prefixes if p.prefixlen > 24])
    guests.prefixes = ["10.30.0.0/16", "10.40.0.0/16"]
    guests.domains = names
    services = await draft.service_group("web")
    services.add(tcp=[80, 443, {{"low": 8000, "high": 8100}}], icmp=[{{"type": 8}}])
    services.remove(udp=[53], icmpv6=[{{"type": 1, "code": {{"low": 0, "high": 5}}}}])
    services.tcp = [443]
    single = [port for port in services.tcp if isinstance(port, int)]
    services.remove(tcp=single, icmp=[*services.icmp])
    entries = [port for port in services.tcp if port != 443]
    services.tcp = entries
    draft.new_address_group("visitors", domains=["login.example.com"])
    draft.new_service_group("web", tcp=[80, 443]).add(udp=[443])
    print(await guests.used_by(), (await services.used_by()).uses)
    services.delete()
    print(guests.name, services.tcp, services.icmp)"""
    assert editor.problems(lines) == []
