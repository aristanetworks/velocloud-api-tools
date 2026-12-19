"""Business policy: the traffic a rule matches and what that traffic gets.

Scope: the destinations a rule applies to: any, the internet, or other Edges.
Routes: how traffic goes to each kind of destination; auto lets the VCO choose.
Steering: which of an Edge's links carry matched traffic.
Error correction: steering that corrects errors once a link's loss (and, for
    realtime traffic, jitter) passes a threshold.
Default rules: the four fixed Default-* rules after a segment's own rules; their
    match and scope are fixed, their action is not.
"""

from collections.abc import Iterable, Mapping
from decimal import Decimal
from typing import Annotated, Final, Literal, Self

from pydantic import Field, model_validator

from pyvelo.config.flatten import FieldPath
from pyvelo.config.model.common import (
    FieldProblem,
    Name,
    RuleName,
    UserModel,
    names_of,
    refuse,
    repeated_names,
)
from pyvelo.config.model.rule_match import GroupRef, RuleMatch
from pyvelo.config.ownership import Ref

type ServiceClass = Literal["transactional", "bulk", "realtime"]
type Scope = Literal["any", "internet", "edge"]
type Priority = Literal["high", "normal", "low"]
type InternetRoute = Literal["multi-path", "direct", "backhaul"]
type EdgeRoute = Literal["auto", "multi-path"]
type NsdRoute = Literal["auto", "multi-path", "direct"]
type SteeringMode = Literal[
    "auto", "preferred", "error-correction", "mandatory", "available"
]
type TransportGroup = Literal["public-wired", "public-wireless", "private-wired"]
type DefaultRuleName = Literal[
    "Default-Internet-UDP",
    "Default-Internet-Other",
    "Default-Any-UDP",
    "Default-Any-Other",
]

DEFAULT_SCOPES: Final[Mapping[DefaultRuleName, Literal["any", "internet"]]] = {
    "Default-Internet-UDP": "internet",
    "Default-Internet-Other": "internet",
    "Default-Any-UDP": "any",
    "Default-Any-Other": "any",
}
DEFAULT_RULES: Final[tuple[DefaultRuleName, ...]] = tuple(DEFAULT_SCOPES)
_UNSUPPORTED: Final = "not supported for business policy rules yet"


class PolicyMatch(RuleMatch):
    """The traffic a business policy rule matches; with nothing given, any traffic."""

    category: str | None = None
    """An application category, by the name the VCO shows, such as Web."""
    ip_version: Literal["both", "ipv4"] = "both"
    """The IP versions matched: both or ipv4; a prefix or icmp needs ipv4."""

    @model_validator(mode="after")
    def _application_or_category(self) -> Self:
        if self.application is not None and self.category is not None:
            raise ValueError("give an application or a category, not both")
        return self

    @model_validator(mode="after")
    def _only_what_is_written(self) -> Self:
        stated: list[FieldPath] = [
            (name,)
            for name, value in (
                ("source", self.source),
                ("protocol", self.protocol),
                ("source_ports", self.source_ports),
                ("destination_ports", self.destination_ports),
            )
            if value is not None
        ]
        destination = self.destination
        if isinstance(destination, GroupRef) and destination.service_group is not None:
            stated.append(("destination", "service_group"))
        refuse([(path, _UNSUPPORTED) for path in stated])
        return self

    @model_validator(mode="after")
    def _ipv4_only(self) -> Self:
        if self.ip_version == "ipv4":
            return self
        refuse([((), f"{what} needs ip_version ipv4") for what in self.ipv4_only_parts])
        return self


class PolicyRoutes(UserModel):
    """How matched traffic is forwarded to each kind of destination."""

    internet: InternetRoute = "multi-path"
    """Traffic to the internet: multi-path through a gateway, direct, or backhaul."""
    edges: EdgeRoute = "multi-path"
    """Traffic to other Edges: multi-path, or auto to let the VCO choose."""
    nsds: NsdRoute = "direct"
    """Traffic to Non SD-WAN Destinations: direct, multi-path, or auto for the VCO."""


class Steering(UserModel):
    """Which of an Edge's links carry matched traffic."""

    mode: SteeringMode = "auto"
    """auto, preferred, error-correction, mandatory or available."""
    transport_group: TransportGroup | None = None
    """The links to steer to, by transport group; absent means any link."""
    port: str | None = None
    """The link to steer to, by the profile's port name, such as GE3."""
    loss_pct: Annotated[Decimal, Field(ge=0, le=100, decimal_places=2)] | None = None
    """With error correction: the packet loss, in percent, that turns it on."""
    jitter_ms: Annotated[int, Field(ge=0)] | None = None
    """With error correction of realtime traffic: the jitter, in ms, to turn it on."""

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        problems: list[FieldProblem] = []
        if self.transport_group is not None and self.port is not None:
            problems.append((("port",), "give a transport group or a port, not both"))
        if self.mode == "auto":
            problems += [
                ((name,), f"mode auto steers to no target; drop {name}")
                for name, value in {
                    "transport_group": self.transport_group,
                    "port": self.port,
                }.items()
                if value is not None
            ]
        thresholds = {"loss_pct": self.loss_pct, "jitter_ms": self.jitter_ms}
        if self.mode != "error-correction":
            problems += [
                ((name,), f"only error-correction has thresholds; drop {name}")
                for name, value in thresholds.items()
                if value is not None
            ]
        elif self.loss_pct is None:
            problems.append(
                (("loss_pct",), "error-correction needs the loss that turns it on")
            )
        refuse(problems)
        return self


class DefaultRuleAction(UserModel):
    """What a business policy rule does to matched traffic, its scope aside."""

    priority: Priority
    """The priority the matched traffic gets: high, normal or low."""
    service_class: ServiceClass = "transactional"
    """The kind of traffic: transactional, bulk or realtime."""
    routes: PolicyRoutes = PolicyRoutes()
    """How the traffic is forwarded to each kind of destination."""
    backhaul_hubs: tuple[Annotated[Name, Ref("Edge")], ...] = ()
    """With internet backhaul: the segment's VPN hubs to backhaul through, by name."""
    steering: Steering = Steering()
    """Which links carry the traffic."""

    @model_validator(mode="after")
    def _action(self) -> Self:
        problems: list[FieldProblem] = []
        backhaul = self.routes.internet == "backhaul"
        if backhaul and not self.backhaul_hubs:
            problems.append(
                (("backhaul_hubs",), "internet backhaul needs at least one hub")
            )
        if self.backhaul_hubs and not backhaul:
            problems.append(
                (
                    ("backhaul_hubs",),
                    "only internet backhaul has hubs; drop backhaul_hubs",
                )
            )
        problems += repeated_names(("backhaul_hubs",), self.backhaul_hubs)
        correcting = self.steering.mode == "error-correction"
        if correcting and self.service_class == "bulk":
            problems.append(
                (("steering", "mode"), "bulk traffic cannot use error-correction")
            )
        elif correcting and self.service_class == "realtime":
            if self.steering.jitter_ms is None:
                problems.append(
                    (
                        ("steering", "jitter_ms"),
                        (
                            "error-correction of realtime traffic needs"
                            " the jitter that turns it on"
                        ),
                    )
                )
        elif self.steering.jitter_ms is not None:
            problems.append(
                (
                    ("steering", "jitter_ms"),
                    (
                        "only realtime traffic has a jitter threshold,"
                        f" not {self.service_class}; drop jitter_ms"
                    ),
                )
            )
        refuse(problems)
        return self


def scope_problems(scope: Scope, action: DefaultRuleAction) -> list[FieldProblem]:
    """What is wrong with *action* in *scope*."""
    problems: list[FieldProblem] = []
    if action.routes.internet == "backhaul" and scope != "internet":
        problems.append(
            (("routes", "internet"), f"backhaul needs scope internet, not {scope}")
        )
    if scope == "edge" and action.routes.edges != "multi-path":
        problems.append((("routes", "edges"), "scope edge needs multi-path"))
    return problems


class PolicyAction(DefaultRuleAction):
    """What a business policy rule does to matched traffic."""

    scope: Scope = "any"
    """The destinations the rule applies to: any, internet or edge (other Edges)."""

    @model_validator(mode="after")
    def _scope(self) -> Self:
        refuse(scope_problems(self.scope, self))
        return self


class BusinessPolicyRule(UserModel):
    """A business policy rule."""

    name: RuleName
    """The rule's name, such as Email bulk/DATA; unique within the business policy."""
    match: PolicyMatch
    """The traffic the rule applies to."""
    action: PolicyAction
    """What the matched traffic gets."""


def _actions(
    at: FieldPath,
    rules: Iterable[BusinessPolicyRule],
    defaults: Mapping[DefaultRuleName, DefaultRuleAction] | None,
) -> Iterable[tuple[FieldPath, DefaultRuleAction]]:
    for rule in rules:
        yield (*at, "business_policy", rule.name, "action"), rule.action
    for name, action in (defaults or {}).items():
        yield (*at, "default_rules", name), action


def policy_problems(
    at: FieldPath,
    hubs: tuple[str, ...],
    rules: Iterable[BusinessPolicyRule],
    defaults: Mapping[DefaultRuleName, DefaultRuleAction] | None,
) -> list[FieldProblem]:
    """What is wrong with a segment's rules given its VPN *hubs*."""
    problems: list[FieldProblem] = []
    if defaults is not None and (
        missing := [n for n in DEFAULT_RULES if n not in defaults]
    ):
        problems.append(
            (
                (*at, "default_rules"),
                (
                    f"missing {', '.join(missing)};"
                    f" give all of {', '.join(DEFAULT_RULES)} or none"
                ),
            )
        )
    for name, action in (defaults or {}).items():
        refused = scope_problems(DEFAULT_SCOPES[name], action)
        if action.steering.mode == "error-correction":
            refused.append(
                (("steering", "mode"), "a default rule cannot use error-correction")
            )
        problems += [
            ((*at, "default_rules", name, *path), message) for path, message in refused
        ]
    for path, action in _actions(at, rules, defaults):
        unknown = [h for h in action.backhaul_hubs if h not in hubs]
        if unknown:
            problems.append(
                (
                    (*path, "backhaul_hubs"),
                    (
                        f"{', '.join(unknown)} is not a VPN hub of the segment;"
                        f" name one of: {names_of(hubs)}"
                    ),
                )
            )
    return problems


def steering_port_problems(
    at: FieldPath,
    ports: frozenset[str],
    rules: Iterable[BusinessPolicyRule],
    defaults: Mapping[DefaultRuleName, DefaultRuleAction] | None,
) -> list[FieldProblem]:
    """A problem for each rule that steers to a port the profile does not have."""
    known = names_of(sorted(ports))
    return [
        (
            (*path, "steering", "port"),
            (
                f"{action.steering.port} is not a port of the profile;"
                f" name one of: {known}"
            ),
        )
        for path, action in _actions(at, rules, defaults)
        if action.steering.port is not None and action.steering.port not in ports
    ]
