"""ModuleReads: what a run of module writes has read of its configurations.

A write reads a module's ``version`` before it sends refs or rebases, and a
module's row to rebase it, to send an insert again or to check what it
stored. Each of those reads answers for every module of the configuration at
once: ``configuration/getConfigurationModules`` with ``noData`` gives every
version, and ``configuration/getConfiguration`` with its modules gives every
row. ``ModuleReads`` keeps what one such read gave, so that the next write of
another module of the same configuration finds its version or row there, and
sends no request of its own.

What is kept stays true for as long as no write could change it. Before a
write is sent (``sending``), its own module is forgotten; a device settings
write, which can change the configuration's other modules as the VCO stores
it, and an insert, which changes which modules the configuration holds,
forget the whole configuration. The version a write stored is then kept
(``stored``). A save makes one ``ModuleReads`` and passes it to each of its
writes; it is not kept from one save to the next, since a value read in an
earlier save would hide another writer's change since.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from pydantic import MISSING

from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleVersion,
    GetConfiguration,
    GetConfigurationModules,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.schemas.configuration import ConfigurationModuleBase

__all__ = ["ModuleReads"]


class _Reader(Protocol):
    """The two reads ``ModuleReads`` makes: the configuration mixin's."""

    async def get_configuration_rows(
        self, request: GetConfiguration
    ) -> list[dict[str, Any]]: ...

    async def get_configuration_module_versions(
        self, request: GetConfigurationModules
    ) -> Sequence[ConfigurationModuleVersion]: ...


type _Key = tuple[int | None, int]
"""A configuration: its enterprise ID (None for the caller's own) and its ID."""


@dataclass
class _Configuration:
    """What was read of one configuration.

    ``versions`` and ``rows`` are by module ID, None until read; a module in
    ``unread_versions`` or ``unread_rows`` was written since, so its entry is
    gone and the next lookup reads again.
    """

    versions: dict[int, str | None] | None = None
    rows: dict[int, dict[str, Any]] | None = None
    unread_versions: set[int] = field(default_factory=set[int])
    unread_rows: set[int] = field(default_factory=set[int])


def _version_of(row: dict[str, Any]) -> str | None:
    version = row.get("version")
    return version if isinstance(version, str) else None


class ModuleReads:
    """The versions and rows of the modules of each configuration, as last read.

    One read gives every module of a configuration; see the module's text
    for how long what it gave is used. The rows given out are those read,
    not copies: a caller does not change them.
    """

    def __init__(self) -> None:
        """Nothing read yet."""
        self._held: dict[_Key, _Configuration] = {}

    async def version(
        self,
        client: _Reader,
        module: ConfigurationModuleBase,
        enterprise_id: int | None,
    ) -> str | None:
        """The ``version`` the VCO holds for *module*; None when no row has its ID.

        From what is held, else from one read of the version of every module
        of its configuration (``versions``). Raises ``ValueError`` when
        *module* has no ``configuration_id``.
        """
        configuration_id = _configuration_id(module)
        held = self._held.get((enterprise_id, configuration_id))
        if held is None or held.versions is None or module.id_ in held.unread_versions:
            versions = await self.versions(client, configuration_id, enterprise_id)
        else:
            versions = held.versions
        return versions.get(module.id_)

    async def versions(
        self,
        client: _Reader,
        configuration_id: int,
        enterprise_id: int | None,
        *,
        modules: Sequence[ConfigurationModuleName] | None = None,
    ) -> dict[int, str | None]:
        """The ``version`` of each module of a configuration, by module ID, read now.

        One ``configuration/getConfigurationModules`` request with ``noData``:
        of every module of configuration *configuration_id*, or with *modules*
        of the modules of those names only. A module the configuration does
        not hold has no entry. A read of every module is kept. Any error of
        the request propagates.
        """
        rows = await client.get_configuration_module_versions(
            GetConfigurationModules(
                enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
                configuration_id=configuration_id,
                modules=MISSING if modules is None else list(modules),
            )
        )
        found = {row.id_: row.version for row in rows}
        if modules is None:
            held = self._configuration(enterprise_id, configuration_id)
            held.versions = dict(found)
            held.unread_versions.clear()
        return found

    async def row(
        self,
        client: _Reader,
        configuration_id: int,
        enterprise_id: int | None,
        module_id: int,
    ) -> dict[str, Any] | None:
        """The row of module *module_id*; None when the configuration holds none.

        From what is held, else from a read of every row (``fresh_rows``).
        """
        held = self._held.get((enterprise_id, configuration_id))
        if held is None or held.rows is None or module_id in held.unread_rows:
            rows = {
                row.get("id"): row
                for row in await self.fresh_rows(
                    client, configuration_id, enterprise_id
                )
            }
            return rows.get(module_id)
        return held.rows.get(module_id)

    async def all_rows(
        self, client: _Reader, configuration_id: int, enterprise_id: int | None
    ) -> list[dict[str, Any]]:
        """Every module row of a configuration.

        From what is held when it holds them all, else read (``fresh_rows``).
        """
        held = self._held.get((enterprise_id, configuration_id))
        if held is None or held.rows is None or held.unread_rows:
            return await self.fresh_rows(client, configuration_id, enterprise_id)
        return list(held.rows.values())

    async def fresh_rows(
        self, client: _Reader, configuration_id: int, enterprise_id: int | None
    ) -> list[dict[str, Any]]:
        """Every module row of a configuration, read now, each as it came.

        One ``configuration/getConfiguration`` request with its modules. The
        rows are kept, and so is each row's version. Raises
        ``ValidationError`` when what the VCO answers is not a configuration;
        an error of the request propagates.
        """
        rows = await client.get_configuration_rows(
            GetConfiguration(
                id_=configuration_id,
                enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
                with_=[GetConfigurationWith.MODULES],
            )
        )
        by_id = {row["id"]: row for row in rows if isinstance(row.get("id"), int)}
        held = self._configuration(enterprise_id, configuration_id)
        held.rows = by_id
        held.versions = {
            module_id: _version_of(row) for module_id, row in by_id.items()
        }
        held.unread_rows.clear()
        held.unread_versions.clear()
        return rows

    def sending(
        self,
        module: ConfigurationModuleBase,
        enterprise_id: int | None,
        *,
        insert: bool,
    ) -> None:
        """Forget what a write of *module*, about to be sent, can change.

        An insert and a device settings write forget the whole configuration;
        any other write forgets *module*'s version and row.
        """
        configuration_id = module.configuration_id
        if configuration_id is None:
            return
        key = (enterprise_id, configuration_id)
        if insert or getattr(module, "name", None) == (
            ConfigurationModuleName.DEVICE_SETTINGS
        ):
            _ = self._held.pop(key, None)
            return
        held = self._held.get(key)
        if held is None:
            return
        if held.versions is not None:
            _ = held.versions.pop(module.id_, None)
            held.unread_versions.add(module.id_)
        if held.rows is not None:
            _ = held.rows.pop(module.id_, None)
            held.unread_rows.add(module.id_)

    def stored(
        self, module: ConfigurationModuleBase, enterprise_id: int | None
    ) -> None:
        """Keep the version *module*, as a write stored it, is held at.

        Its row stays unread: the module is parsed, not as it came. A module
        with no version, or of a configuration not read, keeps nothing.
        """
        configuration_id = module.configuration_id
        if configuration_id is None or not module.version:
            return
        held = self._held.get((enterprise_id, configuration_id))
        if held is None or held.versions is None:
            return
        held.versions[module.id_] = module.version
        held.unread_versions.discard(module.id_)

    def forget(self) -> None:
        """Forget everything read: something else may have changed it."""
        self._held.clear()

    def _configuration(
        self, enterprise_id: int | None, configuration_id: int
    ) -> _Configuration:
        return self._held.setdefault(
            (enterprise_id, configuration_id), _Configuration()
        )


def _configuration_id(module: ConfigurationModuleBase) -> int:
    configuration_id = module.configuration_id
    if configuration_id is None:
        raise ValueError("the module has no configuration ID to read its version by")
    return configuration_id
