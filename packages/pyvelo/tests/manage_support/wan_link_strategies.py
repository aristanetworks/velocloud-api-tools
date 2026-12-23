import functools
from ipaddress import IPv4Address
from typing import Any, Final, get_args

from hypothesis import strategies as st
from pyvelo.config.model.wan_link import (
    ClassesOfService,
    DscpTag,
    ManualBandwidth,
    MeasuredBandwidth,
    ServiceClass,
    StaticSla,
    WanLink,
    wan_link_problems,
)

LINK_NAMES: Final = st.sampled_from(tuple[str, ...](("l1", "l.2", "l 3")))
CLASS_NAMES: Final = st.sampled_from(tuple[str, ...](("voice", "data", "bulk")))
DSCP_TAGS: Final[tuple[DscpTag, ...]] = get_args(DscpTag.__value__)
ADDRESSES: Final = st.integers(0xC0000201, 0xC00002FE).map(IPv4Address)
MBPS: Final = st.integers(1, 10_000) | st.sampled_from((0.5, 2.5, 1e-05))
SLAS: Final = st.builds(
    StaticSla,
    latency_ms=st.integers(0, 500),
    jitter_ms=st.integers(0, 100),
    loss_pct=st.integers(0, 100) | st.sampled_from((0.5, 1.25)),
)
BANDWIDTHS: Final = st.builds(
    ManualBandwidth, up_mbps=MBPS, down_mbps=MBPS
) | st.builds(MeasuredBandwidth, measured=st.sampled_from(("slow_start", "burst")))


@st.composite
def _classes(draw: st.DrawFn) -> ClassesOfService:
    names = draw(st.lists(CLASS_NAMES, min_size=1, unique=True))
    tags = draw(st.lists(st.sampled_from(DSCP_TAGS), min_size=len(names), unique=True))
    sla = draw(st.none() | SLAS)
    classes = {
        name: ServiceClass(
            dscp=tuple(tags[n :: len(names)]),
            bandwidth_pct=draw(st.integers(0, 100)),
            default=n == 0,
            policing=draw(st.booleans()),
            static_sla=sla,
        )
        for n, name in enumerate(names)
    }
    return ClassesOfService(strict_ip_precedence=draw(st.booleans()), classes=classes)


@st.composite
def _link(draw: st.DrawFn, ports: tuple[str, ...]) -> WanLink:
    private = draw(st.booleans())
    mode = draw(st.sampled_from(("active", "backup", "hot_standby")))
    reachable = private and draw(st.booleans())
    service = draw(st.sampled_from(("none", "sla", "classes"))) if private else "none"
    addressed = draw(st.booleans())
    fields: dict[str, Any] = {
        "mode": "private" if private else "public",
        "interfaces": tuple(
            draw(st.lists(st.sampled_from(ports), min_size=1, max_size=2, unique=True))
        ),
        "description": draw(st.sampled_from(("", "LTE backup"))),
        "access": draw(st.sampled_from(("wired", "wireless"))),
        "vlan": draw(st.none() | st.integers(2, 4094)),
        "bandwidth": draw(BANDWIDTHS),
        "link_mode": mode,
        "min_active_links": 1 if mode == "active" else draw(st.sampled_from((1, 2, 3))),
        "sdwan_reachable": reachable,
        "backup_reachable": draw(st.booleans()) if reachable else True,
        "static_sla": draw(SLAS) if service == "sla" else None,
        "classes_of_service": draw(_classes()) if service == "classes" else None,
        "mtu": draw(st.integers(576, 9000)),
        "path_mtu_discovery": draw(st.booleans()),
        "overhead_bytes": draw(st.integers(0, 128)),
        "dynamic_bandwidth": draw(st.booleans()),
        "udp_hole_punching": draw(st.booleans()),
    }
    if addressed:
        source, next_hop = draw(
            st.lists(ADDRESSES, min_size=2, max_size=2, unique=True)
        )
        fields |= {"source": source, "next_hop": next_hop}
    return WanLink.model_validate(fields)


@functools.cache
def wan_links(ports: tuple[str, ...]) -> st.SearchStrategy[dict[str, WanLink]]:
    return st.dictionaries(LINK_NAMES, _link(ports), min_size=1).filter(
        lambda links: not wan_link_problems((), links)
    )
