import importlib.util

from pyvelo import resolvers


def test_resolvers_package_exports_framework_and_resolvers() -> None:
    for name in (
        "BaseResolver",
        "Resolver",
        "ResolverRegistry",
        "ResolverContext",
        "ResolutionError",
        "resolve_name",
        "EdgeResolver",
        "LinkResolver",
        "HubResolver",
        "NetworkServiceResolver",
        "SegmentResolver",
    ):
        assert hasattr(resolvers, name)


def test_config_no_longer_holds_resolver_modules() -> None:
    assert importlib.util.find_spec("pyvelo.config.resolver") is None
    assert importlib.util.find_spec("pyvelo.config.resolvers") is None
