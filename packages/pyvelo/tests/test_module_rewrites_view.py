from pyvelo.client.module_check import MODULE_REWRITES


def test_module_rewrites_are_what_they_were() -> None:
    rewrites = MODULE_REWRITES["deviceSettings"]
    assert set(rewrites.server_owned) == {("**", "clientConnector", "name")}
    assert set(rewrites.readded) == {
        ("segments", "*", "ecmp"),
        ("segments", "*", "ospf", "v6Detail"),
        ("segments", "*", "bgp", "v6Detail", "ospf"),
        ("**", "fips"),
    }
    assert rewrites.ipv6
    assert rewrites.own_order == ()
    assert set(MODULE_REWRITES) == {"deviceSettings"}
