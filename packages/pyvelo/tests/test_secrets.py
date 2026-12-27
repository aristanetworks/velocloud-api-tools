"""Configuration secrets stay out of the text of errors and messages."""

import copy
import re
import traceback
from collections.abc import Iterator
from typing import Annotated, Any, Literal, cast, get_args

import pytest
import pyvelo.core
from manage_testing import ModuleStore
from pydantic import MISSING, Discriminator, Field, ValidationError
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.models.configuration.control_plane.root import ControlPlaneData
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.qos.root import QosData
from pyvelo.client.models.configuration.wan.root import WanData
from pyvelo.client.models.enterprise import service_data
from pyvelo.client.schemas.configuration import (
    DeviceSettingsConfigurationModule,
    FirewallConfigurationModule,
    GetConfiguration,
)
from pyvelo.core import (
    Alias,
    DefaultingModel,
    Key,
    KeyField,
    Path,
    Positional,
    Secret,
    VcoModel,
    hide_secrets,
    is_secret,
)
from pyvelo.core.field_kind import Edge, field_kind
from pyvelo.core.narrowing import is_dict
from pyvelo.core.secrets import declares_secret
from pyvelo.testing import MockVcoClientFactory, make_module_json

OLD, NEW, OTHER = "OLD-md5-made-up", "NEW-md5-made-up", "THIRD-md5-made-up"
ROOTS = (
    FirewallData[Edge],
    QosData[Edge],
    DeviceSettingsData,
    WanData,
    ControlPlaneData,
)


def _models_in(annotation: object) -> Iterator[type[VcoModel]]:
    """Every model class named anywhere inside an annotation."""
    if isinstance(annotation, type) and issubclass(annotation, VcoModel):
        yield annotation
    for arg in get_args(annotation):
        yield from _models_in(arg)


def reachable_classes() -> list[type[VcoModel]]:
    """Every model class the five module data classes reach, each once."""
    seen: list[type[VcoModel]] = []
    todo: list[type[VcoModel]] = list(ROOTS)
    while todo:
        cls = todo.pop()
        if cls in seen:
            continue
        seen.append(cls)
        for fi in cls.model_fields.values():
            todo.extend(_models_in(field_kind(fi).inner_type))
    return seen


def desc(sid: int, name: str) -> dict[str, object]:
    return {
        "segmentId": sid,
        "name": name,
        "type": "REGULAR",
        "segmentLogicalId": f"00000000-0000-0000-0000-{sid:012d}",
    }


def neighbor(password: object = OLD) -> dict[str, Any]:
    """A BGP neighbor; the password is its last key.

    That is where an error's cut-off text shows it.
    """
    return {
        "neighborIp": "192.0.2.1",
        "neighborAS": "65001",
        "enableMd5": True,
        "id": "00000000-0000-0000-0000-0000000000aa",
        "md5Password": password,
    }


def settings(*neighbors: dict[str, Any]) -> dict[str, Any]:
    """Device settings data with one segment whose BGP has *neighbors*."""
    return {
        "lan": {"networks": [], "interfaces": []},
        "segments": [
            {
                "segment": desc(0, "Global Segment"),
                "bgp": {
                    "enabled": True,
                    "override": True,
                    "ASN": "65000",
                    "neighbors": list(neighbors),
                },
            }
        ],
    }


def ds(raw: dict[str, Any]) -> DeviceSettingsConfigurationModule:
    return DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", copy.deepcopy(raw), configuration_id=10)
    )


async def test_a_row_that_does_not_parse_raises_without_its_values(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = ModuleStore()
    bad = {k: v for k, v in neighbor().items() if k != "neighborAS"}
    store.add_configuration(
        {
            "id": 10,
            "name": "Edge Specific Profile",
            "modules": [
                make_module_json(
                    "deviceSettings", settings(bad), module_id=11, configuration_id=10
                )
            ],
        }
    )
    client = await mock_vco_client(store)
    request = GetConfiguration(id_=10, with_=[GetConfigurationWith.MODULES])
    with pytest.raises(ValidationError) as exc:
        _ = await client.configuration.get_configuration(request)
    text = "".join(traceback.format_exception(exc.value))
    assert "neighborAS" in text
    assert "Field required" in text
    assert OLD not in text
    assert "input_value" not in text
    # The values are still there for a program that asks for them.
    assert exc.value.errors()[0]["input"]["md5Password"] == OLD


class TaggedA(VcoModel):
    kind: Literal["a"] = "a"
    secret: str


class TaggedB(VcoModel):
    kind: Literal["b"] = "b"
    secret: str


class Inner(VcoModel):
    secret: str = "s"


class Holder(VcoModel):
    name: str = "x"
    inner: Inner = Field(default_factory=Inner)
    defaulted: Annotated[Inner, DefaultingModel(Inner)] = Field(default_factory=Inner)
    tagged: list[Annotated[TaggedA | TaggedB, Discriminator("kind")]] = Field(
        default_factory=list
    )
    ports: list[int] = Field(default_factory=list)
    by_number: dict[int, TaggedA] = Field(default_factory=dict)


SEGMENT = ("segments", Key("Global Segment"))
NEIGHBOR = Path((*SEGMENT, "bgp", "neighbors", Key("192.0.2.1")))


class Marked(VcoModel):
    plain: str = ""
    password: Annotated[str, Secret()] = ""


def test_is_secret() -> None:
    assert is_secret(Marked.model_fields["password"]) is True
    assert is_secret(Marked.model_fields["plain"]) is False


# The fields of the module data that hold a secret. Marking one, or adding a
# field whose name looks like one, means changing one of these two sets.
SECRET_FIELDS = frozenset(
    {
        "BgpNeighbor.md5_password",
        "CssIpsecSiteData.psk",
        "EdgeSnmpV2c.community",
        "EdgeSnmpV2c.community_list",
        "LanWirelessInterface.passphrase",
        "Md5AuthKey.key",
        "RoutedInterfaceAddressing.password",
        "RoutedInterfaceAddressingV6.password",
        "RoutedInterfaceCellular.password",
        "RoutedInterfaceCellular.sim_pin",
        "RoutedInterfaceOspf.authentication_passphrase",
        "SnmpV3User.passphrase",
        "WanNetwork.isp_key",
        "WanNetwork.password",
    }
)
NOT_SECRET = frozenset(
    {
        "BgpFilterActionValue.community_additive",
        "CssIpsecSiteData.psk_type",
        "Md5AuthKey.key_number",
        "SegmentBgp.uplink_community",
    }
)
LOOKS_SECRET = re.compile(
    r"passw|passphrase|secret|psk|community|(^|_)key($|_)|token|(^|_)pin($|_)|credential"
)


def reachable_fields() -> dict[str, bool]:
    """``"Class.field"`` to whether it is marked.

    For every class the module data classes reach.
    """
    return {
        f"{cls.__name__}.{name}": is_secret(fi)
        for cls in reachable_classes()
        for name, fi in cls.model_fields.items()
    }


def test_the_secret_fields_of_the_module_data_are_the_recorded_set() -> None:
    fields = reachable_fields()
    assert frozenset(name for name, marked in fields.items() if marked) == SECRET_FIELDS
    looks = {name for name in fields if LOOKS_SECRET.search(name.split(".")[1])}
    assert looks - SECRET_FIELDS == NOT_SECRET


def test_the_credentials_of_enterprise_services_are_marked() -> None:
    marked = {
        f"{cls.__name__}.{name}"
        for cls in vars(service_data).values()
        if isinstance(cls, type) and issubclass(cls, VcoModel)
        for name, fi in cls.model_fields.items()
        if name in cls.__annotations__ and is_secret(fi)
    }
    assert marked == {
        "RadiusServer.secret",
        "TacacsServiceData.shared_secret",
        "AzureVendorSpecificData.client_secret",
        "ZscalerVendorSpecificData.api_token",
        "ZscalerVendorSpecificData.password",
        "AwsVendorSpecificData.access_key",
        "AwsVendorSpecificData.secret_key",
        "AwsVendorSpecificData.session_token",
        "SseVendorSpecificData.password",
        "LocalUiCredentialsData.password",
        "BaseCloudSecurityCredentials.password",
        "ZscalerCloudSecurityCredentials.api_token",
    }


@pytest.mark.parametrize(
    ("path", "value", "hidden"),
    [
        (Path((*NEIGHBOR.parts, "md5Password")), OLD, "***"),
        # A path written with the python name of the field.
        (Path((*NEIGHBOR.parts, "md5_password")), OLD, "***"),
        (Path((*NEIGHBOR.parts, "md5Password")), MISSING, MISSING),
        # A whole item, as the value of an added neighbor is.
        (
            NEIGHBOR,
            {"neighborIp": "192.0.2.1", "md5Password": OLD},
            {"neighborIp": "192.0.2.1", "md5Password": "***"},
        ),
        # The whole document; a key the models do not know is left as it is.
        (
            Path(()),
            {
                "snmp": {
                    "snmpv2c": {
                        "community": "c",
                        "communityList": ["a"],
                        "allowedIp": ["10.0.0.1"],
                    }
                },
                "unknown": {"password": "kept"},
            },
            {
                "snmp": {
                    "snmpv2c": {
                        "community": "***",
                        "communityList": "***",
                        "allowedIp": ["10.0.0.1"],
                    }
                },
                "unknown": {"password": "kept"},
            },
        ),
        # Below a secret field.
        (Path(("snmp", "snmpv2c", "communityList", 0)), "a", "***"),
        # An item of a list without a key.
        (
            Path(("snmp", "snmpv3", "users", 0)),
            {"name": "u", "passphrase": "p"},
            {"name": "u", "passphrase": "***"},
        ),
        # An item of a list of a union: a field of any variant counts.
        (
            Path(("lan", "interfaces", 0)),
            {"name": "WLAN1", "type": "wireless", "ssid": "s", "passphrase": "p"},
            {"name": "WLAN1", "type": "wireless", "ssid": "s", "passphrase": "***"},
        ),
        # A map of models: its keys are not field names.
        (
            Path(("models",)),
            {
                "edge510": {
                    "routedInterfaces": [
                        {
                            "name": "GE3",
                            "addressing": {"password": "p"},
                            "ospf": {"authPassphrase": "p"},
                        }
                    ]
                }
            },
            {
                "edge510": {
                    "routedInterfaces": [
                        {
                            "name": "GE3",
                            "addressing": {"password": "***"},
                            "ospf": {"authPassphrase": "***"},
                        }
                    ]
                }
            },
        ),
        (
            Path(
                (
                    "models",
                    "edge510",
                    "routedInterfaces",
                    Key("GE3"),
                    "addressing",
                    "password",
                )
            ),
            "p",
            "***",
        ),
        (
            Path(("ntpServer",)),
            {"keys": [{"keyNumber": 1, "key": "k"}]},
            {"keys": [{"keyNumber": 1, "key": "***"}]},
        ),
        (Path((*SEGMENT, "bgp", "ASN")), "65000", "65000"),
        (Path(("nope", "password")), "kept", "kept"),
    ],
)
def test_hide_secrets(path: Path, value: object, hidden: object) -> None:
    given = copy.deepcopy(value)
    assert hide_secrets(DeviceSettingsData, path, value) == hidden
    assert value == given  # the value given is not changed


def test_hide_secrets_without_a_model_hides_nothing() -> None:
    assert hide_secrets(None, Path(("a", "password")), "kept") == "kept"


def rule(n: int) -> dict[str, Any]:
    return {
        "name": f"rule-{n:03d}",
        "ruleLogicalId": f"00000000-0000-0000-0000-{n:012d}",
        "action": {"allow_or_deny": "allow"},
        "match": {"dport_low": 1000 + n, "dport_high": 1000 + n},
        "loggingEnabled": False,
    }


def firewall(n: int) -> dict[str, Any]:
    return {
        "segments": [
            {
                "segment": desc(0, "Global Segment"),
                "outbound": [rule(i) for i in range(n)],
            }
        ]
    }


def test_hide_secrets_walks_a_tuple_as_it_walks_a_list() -> None:
    item = ({"neighborIp": "192.0.2.1", "md5Password": OLD},)
    path = Path((*SEGMENT, "bgp", "neighbors"))
    assert hide_secrets(DeviceSettingsData, path, item) == [
        {"neighborIp": "192.0.2.1", "md5Password": "***"}
    ]
    assert hide_secrets(
        DeviceSettingsData, Path(("snmp", "snmpv2c")), {"communityList": ("a", "b")}
    ) == {"communityList": "***"}


def test_hide_secrets_does_not_walk_an_object_that_can_hold_no_secret() -> None:
    # A firewall of thousands of rules costs nothing to show.
    module = FirewallConfigurationModule[Edge].model_validate(
        make_module_json("firewall", firewall(2), configuration_id=10)
    )
    model = type(module.data)
    assert not declares_secret(model)
    raw = firewall(2)
    assert hide_secrets(model, Path(()), raw) is raw
    # A tuple is still read as the list it is.
    segments = tuple(raw["segments"])
    hidden = hide_secrets(model, Path(("segments",)), segments)
    assert hidden == raw["segments"]
    assert cast("list[object]", hidden)[0] is segments[0]


class Login(VcoModel):
    user_name: str = ""
    pass_word: Annotated[str | int | None, Secret()] = None


class Vault(VcoModel):
    login: Login | MISSING = MISSING
    logins: Annotated[list[Login], KeyField("user_name")] = Field(default_factory=list)
    spare_logins: list[Login] = Field(default_factory=list)
    by_site: dict[str, Login] = Field(default_factory=dict)
    words: Annotated[list[str], Positional(), Secret()] = Field(default_factory=list)
    free_form: dict[str, Any] = Field(default_factory=dict)


def login(name: str, secret: object) -> dict[str, object]:
    return {"userName": name, "passWord": secret}


@pytest.mark.parametrize("secret", [None, "", 0, 1234, "***"])
def test_a_secret_of_any_json_type_is_masked(secret: object) -> None:
    stored = {"login": login("a", secret), "words": []}
    document = hide_secrets(Vault, Path(()), stored)
    assert document == {"login": login("a", "***"), "words": "***"}


def test_which_models_declare_a_secret() -> None:
    assert declares_secret(Vault)
    assert not declares_secret(FirewallData[Edge])
    assert not declares_secret(QosData[Edge])
    assert declares_secret(DeviceSettingsData)
    assert declares_secret(WanData)
    assert pyvelo.core.HIDDEN == "***"


class Chain(VcoModel):
    """A class that holds itself, and no secret at any depth."""

    name: str = ""
    links: list["Chain"] = Field(default_factory=list)
    by_name: dict[str, "Chain"] = Field(default_factory=dict)


class Branch(VcoModel):
    name: str = ""
    code: str | MISSING = MISSING
    vault: Vault | MISSING = MISSING
    token: Annotated[dict[str, Any] | MISSING, Secret()] = MISSING
    chain: Chain | MISSING = MISSING


class Bank(VcoModel):
    branches: Annotated[list[Branch], KeyField("name", alt="code")] = Field(
        default_factory=list
    )
    spare_branches: list[Branch] = Field(default_factory=list)
    holder: Login | Marked | MISSING = MISSING
    code_as: Annotated[str, Alias("codeAS"), Secret()] = ""


def branch(name: str, code: str) -> dict[str, Any]:
    """A branch each of whose secrets says where it is stored."""
    return {
        "name": name,
        "code": code,
        "vault": {
            "login": login("a", f"{name}-a"),
            "logins": [login("b", f"{name}-b"), login("c", f"{name}-c")],
            "spareLogins": [login("d", f"{name}-d"), login("e", f"{name}-e")],
            "bySite": {"x": login("f", f"{name}-f")},
            "words": [f"{name}-word"],
        },
        "token": {"passWord": f"{name}-token"},
    }


BANK: dict[str, Any] = {
    "branches": [branch("north", "n"), branch("south", "s")],
    "spareBranches": [branch("east", "e"), branch("west", "w")],
    "holder": {"plain": "p", "password": "s-holder"},
    "codeAS": "s-code",
}


def masked_bank() -> dict[str, Any]:
    return cast("dict[str, Any]", hide_secrets(Bank, Path(()), BANK))


def test_a_class_that_holds_itself_declares_no_secret_of_its_own() -> None:
    assert not declares_secret(Chain)
    assert declares_secret(Branch)
    assert declares_secret(Bank)
    assert declares_secret(Login)
    assert not declares_secret(Holder)


def test_a_place_that_holds_one_class_or_another_has_the_secrets_of_both() -> None:
    assert masked_bank()["holder"] == {"plain": "p", "password": "***"}
    stored = {"holder": {"password": "s-1", "passWord": "s-2", "plain": "***"}}
    document = hide_secrets(Bank, Path(()), stored)
    assert document == {
        "holder": {"password": "***", "passWord": "***", "plain": "***"}
    }


# --- a value of another shape than its field declares -------------------------


class Shapes(VcoModel):
    """A ``Login`` in each way a field can hold one."""

    one: Login | MISSING = MISSING
    several: list[Login] = Field(default_factory=list)
    keyed: Annotated[list[Login], KeyField("user_name")] = Field(default_factory=list)
    either: Login | list[Login] | MISSING = MISSING
    by_site: dict[str, Login] = Field(default_factory=dict)
    vault: Vault | MISSING = MISSING


SEEN = login("f", "s-f")
HID = login("f", "***")

OTHER_SHAPES: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    # A list where a map is declared: an item is an entry of the map, ...
    "a list for a map": ({"bySite": [SEEN]}, {"bySite": [HID]}),
    # ... or a map itself, ...
    "a list of maps for a map": ({"bySite": [{"x": SEEN}]}, {"bySite": [{"x": HID}]}),
    # ... also where a key of that map is spelled as a field, ...
    "a list of maps whose key is a field's": (
        {"bySite": [{"userName": SEEN}]},
        {"bySite": [{"userName": HID}]},
    ),
    # ... at any depth of lists.
    "a list of lists for a map": (
        {"bySite": [[SEEN, {"x": SEEN}], "text", 7, None]},
        {"bySite": [[HID, {"x": HID}], "text", 7, None]},
    ),
    "a list for a map two levels down": (
        {"vault": {"bySite": [SEEN]}},
        {"vault": {"bySite": [HID]}},
    ),
    # One model where a map is declared: a key that holds no object is a field.
    "one model for a map": ({"bySite": SEEN}, {"bySite": HID}),
    "a list under a secret's key of a map": (
        {"bySite": {"passWord": [SEEN]}},
        {"bySite": {"passWord": "***"}},
    ),
    # A map where only a list is declared: an entry is an item.
    "a map for a list": ({"several": {"e0": SEEN}}, {"several": {"e0": HID}}),
    "a map for a keyed list": ({"keyed": {"e0": SEEN}}, {"keyed": {"e0": HID}}),
    "a map for a list, its key a field's": (
        {"several": {"userName": SEEN}},
        {"several": {"userName": HID}},
    ),
}

SAME_SHAPES: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    # What the field declares.
    "a map": ({"bySite": {"x": SEEN}}, {"bySite": {"x": HID}}),
    "a map whose key is spelled as a secret": (
        {"bySite": {"passWord": SEEN, "userName": None}},
        {"bySite": {"passWord": HID, "userName": None}},
    ),
    "one model or a list of them": (
        {"either": SEEN, "one": SEEN, "several": [SEEN], "keyed": [SEEN]},
        {"either": HID, "one": HID, "several": [HID], "keyed": [HID]},
    ),
    "a list where one or a list is declared": ({"either": [SEEN]}, {"either": [HID]}),
    # A key the classes do not know, where one model can be: all below is data.
    "a key no class declares": (
        {"one": {"e0": SEEN}, "either": {"e0": SEEN}, "e0": SEEN},
        {"one": {"e0": SEEN}, "either": {"e0": SEEN}, "e0": SEEN},
    ),
    # Another shape, read as it was before.
    "a list for one model": ({"one": [SEEN]}, {"one": [HID]}),
    "one item for a list": ({"several": SEEN}, {"several": HID}),
    "a list under a key of a map": (
        {"bySite": {"x": [SEEN], "userName": [SEEN]}},
        {"bySite": {"x": [HID], "userName": [HID]}},
    ),
    "no object at all": (
        {"bySite": "text", "several": 7, "keyed": None, "one": "***"},
        {"bySite": "text", "several": 7, "keyed": None, "one": "***"},
    ),
    "items that are no objects": (
        {"bySite": {"x": "text", "userName": "f"}, "several": ["***", 7]},
        {"bySite": {"x": "text", "userName": "f"}, "several": ["***", 7]},
    ),
}


@pytest.mark.parametrize("name", list(OTHER_SHAPES))
def test_a_value_of_another_shape_has_its_secrets_hidden(name: str) -> None:
    document, hidden = OTHER_SHAPES[name]
    given = copy.deepcopy(document)
    assert hide_secrets(Shapes, Path(()), document) == hidden
    assert document == given


@pytest.mark.parametrize("name", list(SAME_SHAPES))
def test_a_value_of_the_declared_shape_is_hidden_as_declared(name: str) -> None:
    document, hidden = SAME_SHAPES[name]
    assert hide_secrets(Shapes, Path(()), document) == hidden


def places(value: object, path: tuple[str | int, ...] = ()) -> Iterator[Path]:
    """The path of every value in the JSON *value*, itself first."""
    yield Path(path)
    if is_dict(value):
        for key, item in value.items():
            yield from places(item, (*path, cast("str", key)))
    elif isinstance(value, list):
        for position, item in enumerate(cast("list[object]", value)):
            yield from places(item, (*path, position))


def at(value: object, path: Path) -> object:
    for part in path.parts:
        if isinstance(value, str):
            return value  # the mask of all below
        value = cast("Any", value)[part]
    return value


@pytest.mark.parametrize("name", [*OTHER_SHAPES, *SAME_SHAPES])
def test_a_part_of_a_value_is_hidden_as_it_is_in_the_whole(name: str) -> None:
    document, _ = (OTHER_SHAPES | SAME_SHAPES)[name]
    whole = hide_secrets(Shapes, Path(()), document)
    for path in places(document):
        part = hide_secrets(Shapes, path, at(document, path))
        assert part == at(whole, path), path
