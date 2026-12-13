"""The VCO and enterprise a configuration is applied to."""

from typing import Literal

from pyvelo.config.model.common import Name, UserModel


class Target(UserModel):
    """The VCO and enterprise that a set of files configures."""

    kind: Literal["Target"]
    """Always Target."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: Name
    """A short name for this target."""
    vco: str
    """The VCO host name, such as vco.example.net."""
    enterprise: str
    """The enterprise name as the VCO shows it."""
    licence: str | None = None
    """The Edge licence that new Edges get, by name."""
