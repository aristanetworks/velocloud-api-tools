"""ApplicationResolver — resolves application names to ApplicationIdentity.

Resolution is via the VCO API.
"""

from collections.abc import Sequence
from typing import ClassVar, Self, override

from pydantic import MISSING

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetRoutableApplications
from pyvelo.core.identity import (
    ApplicationId,
    ApplicationIdentity,
    ApplicationName,
    IdentityKey,
)
from pyvelo.resolvers.base import BaseResolver, ResolverContext


def category_names(classes: Sequence[str]) -> dict[int, str]:
    """Each application class's name in a catalogue, by the class ID that indexes it."""
    return dict(enumerate(classes))


class ApplicationResolver(BaseResolver[ApplicationIdentity]):
    """Resolves an application identifier to an :class:`ApplicationIdentity`.

    Accepts:
        - :class:`ApplicationName`: human-readable application name (display or
          canonical).
        - :class:`ApplicationId`: numeric application ID.

    Loads via ``configuration/getApplications``, with the application classes.
    """

    identity_type: type[ApplicationIdentity] = ApplicationIdentity
    ambiguity_key: ClassVar[str] = "id"

    def __init__(self, client: VcoClientProtocol) -> None:
        """An empty resolver that loads the catalog through *client*."""
        super().__init__(client)
        self._classes: list[str] = []

    def category_name(self, category_id: int) -> str | None:
        """The name of application class *category_id*, else None."""
        return self._class_name(category_id) if self.loaded else None

    def _class_name(self, category_id: int) -> str | None:
        if 0 <= category_id < len(self._classes):
            return self._classes[category_id]
        return None

    @override
    def unloaded(self) -> Self:
        twin = super().unloaded()
        twin._classes = []
        return twin

    @override
    def lookup_key(self, key: IdentityKey[ApplicationIdentity]) -> ApplicationIdentity:
        match key:
            case ApplicationName(value=name):
                return self.lookup(name)
            case ApplicationId(value=v):
                return self._by_key("id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        request = GetRoutableApplications()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id
        if context.edge_id is not None:
            request.edge_id = context.edge_id

        result = await self._client.configuration.get_applications.send(request)

        self._clear()

        catalog = result.all
        self._classes = list(catalog.application_classes)
        class_of = catalog.application_to_application_class
        apps = catalog.applications or []
        for app in apps:
            display = app.display_name
            if display is MISSING or display is None:  # pyright: ignore[reportUnnecessaryComparison]  # ApplicationItem requires it; a client whose apps lack it falls back to the name
                display = app.name
            if display is MISSING:
                continue

            app_id = app.id_
            class_id = class_of.get(str(app_id))
            category = None if class_id is None else self._class_name(class_id)
            identity = ApplicationIdentity(name=display, id=app_id, category=category)
            self._register(display, identity, id=app_id)
