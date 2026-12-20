"""The kinds of image the software and firmware update lists hold."""

from enum import StrEnum


class SoftwareUpdateType(StrEnum):
    IMAGE = "image"
    MODEM_IMAGE = "modemimage"
    FACTORY_IMAGE = "factoryimage"
    PLATFORM_IMAGE = "platformimage"
