from pyvelo.client.enums.configuration import (
    ConfigurationModuleName,
    python_module_name,
)

PYTHON_NAMES = {
    "metaData": "meta_data",
    "properties": "properties",
    "analyticsSettings": "analytics_settings",
    "imageUpdate": "image_update",
    "controlPlane": "control_plane",
    "managementPlane": "management_plane",
    "deviceSettings": "device_settings",
    "WAN": "wan",
    "QOS": "business_policy",
    "firewall": "firewall",
    "atpMetadata": "atp_metadata",
}


def test_every_module_has_a_python_name() -> None:
    assert {m.value: python_module_name(m) for m in ConfigurationModuleName} == (
        PYTHON_NAMES
    )


def test_a_text_that_is_no_vco_name_is_kept() -> None:
    assert python_module_name("business_policy") == "business_policy"
    assert python_module_name("x") == "x"
