"""Support for the live configuration-save tests: reading, restoring and redacting.

The tests that use this write to a real Orchestrator, so everything here is
about leaving it as it was found. Nothing names a lab entity: targets are found
at run time, and every message refers to them by position and module type only.

The live tests import this module by name: its directory is on ``pythonpath``
in the root ``pyproject.toml``. It is test support and no part of the library.

A failed test reports what ``failure_text`` makes of its exception and where
it was raised, never the exception's own text: that quotes names and values
of the lab. ``check`` and ``pytest.fail`` word a failure for the report as it
is; a ``LiveSuiteError`` carries a message that is safe to show. A restore
that fails after its test failed is one worded failure that says both, each
error as ``failure_text`` gives it, with no exception chained to it
(``restoring``): a chained exception would be reported with its own text.

Running the live suite
----------------------

The suite is deselected by default. It reads the Orchestrator the library's
own variables name, ``VCO_HOST`` and ``VCO_TOKEN`` (and ``VCO_ENTERPRISE_ID``
when the token is not an enterprise's own). It writes only when two more
variables say that it may:

    PYVELO_IT_WRITE_HOST            the host name of the Orchestrator the suite
                                    may write to: the host of VCO_HOST, alone
    PYVELO_IT_WRITE_ENTERPRISE_ID   the ID of the enterprise it may write to:
                                    the token's own, or VCO_ENTERPRISE_ID

Both are checked against the client before anything is written: the host
against the one the client is connected to, the enterprise by asking the
Orchestrator which enterprise the run's requests address. Unset, the tests
that write are skipped and say so. Set and not matching, they fail, and
nothing is written. Set them for a lab, and never in a file that also serves
a production tenant.

The tests that make a hub of an Edge or a cluster need one more:

    PYVELO_IT_HUB                   the logical ID of the Edge or the hub cluster
                                    the suite may make a hub of a marked profile
                                    and remove again; unset, those tests skip

    uv run --env-file .env pytest -m "integration and not live_write"   # reads only
    uv run --env-file .env pytest -m integration                        # everything

Within that enterprise the suite writes only to what its owner marked, with
a word in the description of the edge or profile on the Orchestrator:

    pyvelo-it-target            the suite may edit the modules of this edge
                                or profile; it puts each back as it found it
    pyvelo-it-with-edges        on a profile, beside pyvelo-it-target: it may
                                be edited though edges are assigned to it
                                (each of them receives every change)
    pyvelo-it-replace-modules   on an edge, beside pyvelo-it-target: the suite
                                may also delete and insert whole modules of
                                the edge (its firewall and QoS)

A marked profile with edges assigned and no ``pyvelo-it-with-edges`` is
passed over. Everything unmarked is read and never written. With nothing
marked, each test that writes is skipped and says which mark it wants.

A test that writes is marked ``live_write``. The client the suite connects
(``connect``) refuses, with ``WritesRefusedError`` and before anything is sent:

* every portal call that is not a read, except the three writes the suite
  makes itself: ``update_configuration_module``,
  ``insert_configuration_module`` and ``delete_configuration_module`` of the
  client (``delete_module`` and ``delete_again`` send through the last), and
  the twelve role calls of a hub (``enable_edge_hub``, ``disable_cluster_backhaul``
  and the rest, below). A read is a method whose name starts with ``get``,
  ``list`` or ``is``. This covers a raw ``client.portal(...)`` and every other
  write method of the client (``create_edge``, ``delete_edge``, the enterprise,
  object-group and network-segment writes, the diagnostic bundles and the
  rest). The exceptions are what this run makes and removes again, each named
  with ``pyvelo-it-``: ``create_edge`` of an edge on a profile marked as a
  target or one this run created; ``create_enterprise_profile`` (a clone of
  the enterprise template); the insert of a network service, an object group
  or a network segment; an update of one this run inserted, to a name of the
  suite; and the delete of an edge, a profile or an object only by an ID this
  run created. ``enable_edge_hub`` and ``disable_edge_hub`` are sent for an
  edge this run created on a marked profile and its device settings module,
  outside any ``restoring`` block, and for an edge marked as a target inside
  a ``restoring`` block on the device settings module of a marked profile
  that the call names;
* those three writes from a test that is not marked ``live_write``, outside a
  ``restoring`` block, or to a module no open block found or inserted: the
  suite can only write what it will put back. A delete names its module by ID
  alone, so the block that found or inserted that ID must itself be on an edge
  marked ``pyvelo-it-replace-modules``, and on a firewall or a QoS module: the
  suite inserts no other, so it could not put another back. An insert of a
  module of any other name is refused for the same reason from the other
  side: the suite could not delete it again. ``delete_again``
  sends one more delete, inside the block a module was deleted in, for a
  module an answer to this run said was deleted: a test records with it what
  the Orchestrator answers for a module that is gone;
* a role call of a hub unless the test is marked ``live_write``, a
  ``restoring`` block is open on the device settings module of a marked
  profile that the call's ``configurationId`` and ``moduleId`` name, and the
  call's ``id`` is the Edge or the cluster ``admit_hub`` found for
  ``PYVELO_IT_HUB`` (an Edge's role call takes an Edge ID, a cluster's a
  cluster ID: one for the wrong kind is refused).

The restore of a module does not undo a role call: a cluster keeps its role
data and a deleted Edge hub service is not made again. A test that makes a hub
removes it again itself, in a ``finally``.

One hole is left: a second client that a test builds itself is not guarded
(nor are the websocket calls of the client, remote diagnostics). A live test
uses the ``vco_client`` fixture.

``restoring`` is the one way a test writes: it records a module's raw data
first (in a private file under ``$PYVELO_IT_BACKUP_DIR``, which must be outside
the repository, else a new temp directory; it holds no refs but a QoS module's,
kept to insert it again, and never a client-connector ref; it is removed once
the module is back) and,
however the test ends, puts it back and checks that it is back. The restore
sends the data, and, for a deviceSettings or QoS module whose data has
segments, the module's refs as read in the same step (never from the backup),
less the append-only names, as every pipeline save of such a module does: the
VCO runs its processors on every such write, and a write without refs could
make them replace the module's whole association set. Any other module is
restored with data alone. The restore
undoes what this run did and nothing else. A module this run inserted is
deleted; one it deleted is inserted again; one it wrote gets its original data
back. A delete that was sent and not answered as done (an error, a row count
of 0, or no answer) leaves the module there or gone, and the restore puts
either right. The run holds such a delete until a restore sees the module
still there, and no longer than its block: a later block that finds the
module gone did not delete it. An insert that ended with no answer on what
became of it may have stored a module whose ID the run was never told: one cut
off on its way or on the way back (a read or write timeout or error, a
connection closed mid-answer), one interrupted or cancelled mid-call, one
answered with an HTTP status of 500 or above, and one whose answer cannot be
read. No other failed insert counts: not one that was never transmitted, and
not one the Orchestrator answered with an error or with a lower HTTP status,
after which an unknown module is another writer's. The restore of the block
such an insert was sent in takes a module it finds there for that one, and
undoes it as a module this run inserted, where the module was not there when
the block opened, its ID is higher than every module ID the run has found,
inserted or deleted by then (the Orchestrator numbers modules upward), and,
where the block found a module, the run deleted that one or sent a delete of
it. That module counts as this run's own on
one assumption, which the suite cannot check: that no other writer inserted
that module on the same marked edge while the block was open. The run holds
such an insert no longer than its block either: a module a later block finds
is left alone. Where the module is not as the Orchestrator
last answered this run
(another writer changed it, added it or removed it), the restore leaves it
alone and fails the test. On an Orchestrator that answers a write with a row
count, what it stored is not known, and the original is written back without
that comparison. Ctrl-C is held while a module is put back. A failure names the
backup file and never prints the data, and every backup still there when the
run ends is listed in its summary.

What the Orchestrator does to a module as it stores it, seen on a lab:

* It adds ``routeMapsVersion`` to a deviceSettings segment entry that lacks it
  on a write (``settle``). A comparison ignores that key where the module as it
  was before the write lacked it; the key is then accepted drift, and it stays
  in a module the suite has written.
* It re-derives the refs of a deviceSettings module from its data when the data
  changes: ref IDs are re-issued, and a ref whose object is gone is dropped (it
  cannot be written back). The refs of a firewall or WAN module are left as they
  were. A client-connector ref carries a login token that is new on every read.
  A save through the library of a deviceSettings or QoS module with segments
  sends its complete refs as read (the derived refs), so a test that saves
  one leaves the refs to the library, and a test edits no ref but through the
  field that owns it. The restore sends the refs as read at the restore, as
  described above, and compares data only.
* It assigns ``ruleLogicalId`` to a rule added without one (the tests that add
  rules allow it).
* Some modules of a lab are not valid as they stand and refuse any write, even
  of their own data: ``pick_writable_edge`` passes over those, and fails the
  test when every marked candidate refuses.
"""

from __future__ import annotations

import atexit
import copy
import json
import os
import pathlib
import re
import signal
import sys
import tempfile
import threading
import uuid
import weakref
from contextlib import aclosing, asynccontextmanager, contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal, NoReturn, cast

import httpx2
import pytest
from pydantic import MISSING, BaseModel, RootModel, ValidationError
from pyvelo.client import (
    ConfigConflictError,
    VcoClient,
    VcoEmptyResultError,
    VcoHttpError,
    VcoOperationError,
)
from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.enums.profiles import (
    GetConfigurationWith,
    GetEnterpriseConfigurationsWith,
)
from pyvelo.client.exceptions import is_precondition_answer
from pyvelo.client.schemas.configuration import (
    AnyStoredModule,
    ConfigurationModuleUpdate,
    DeleteConfigurationModule,
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
    GetConfiguration,
    InsertConfigurationModule,
    InsertConfigurationModuleResult,
    InsertFirewallConfigurationModule,
    InsertQosConfigurationModule,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.edge import (
    GetEdgeConfigurationModules,
    GetEdgeConfigurationStack,
)
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterprise, GetEnterpriseEdges
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.core import (
    Alias,
    ConfigContext,
    PaginatedResult,
    PaginatedVcoModel,
    RowsModifiedConfirmation,
    VcoModel,
)
from pyvelo.core.identity import HubLogicalId, ResolutionError
from pyvelo.engine.configuration import ALWAYS_SEND_REFS
from pyvelo.engine.contracts import APPEND_ONLY_REF_NAMES
from pyvelo.engine.diff import Add, Edit, Locator, Remove, Set, diff
from pyvelo.engine.json import ABSENT, Absent
from pyvelo.engine.normalize import is_owned, strip_owned
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.resolvers.base import ResolverContext
from pyvelo.resolvers.hub import HubResolver

if TYPE_CHECKING:
    from collections.abc import (
        AsyncGenerator,
        Awaitable,
        Callable,
        Generator,
        Iterable,
        Mapping,
        Sequence,
    )

    from pyvelo.client.schemas.configuration import DeleteConfiguration
    from pyvelo.client.schemas.edge import (
        CreateEdge,
        DeleteEdge,
        DisableEdgeHub,
        EnableEdgeHub,
    )
    from pyvelo.client.schemas.profiles import CreateProfile
    from pyvelo.engine.json import Json

SYNTHETIC_PREFIX = "pyvelo-it-"
"""Every rule, description and the like these tests add starts with this."""

TARGET_MARK = "pyvelo-it-target"
WITH_EDGES_MARK = "pyvelo-it-with-edges"
REPLACE_MODULES_MARK = "pyvelo-it-replace-modules"
"""The words an owner puts in the description of an edge or profile (see the
docstring).
"""

_MARKS = (TARGET_MARK, WITH_EDGES_MARK, REPLACE_MODULES_MARK)

REPLACE_MODULES_REMEDY = (
    f"put {REPLACE_MODULES_MARK} beside {TARGET_MARK} in the description of an "
    "edge the suite may delete and insert modules of"
)
NOT_A_TARGET = (
    f"the test tried to write to an edge or profile that is not marked {TARGET_MARK}; "
    "nothing was written; take the target from pick_writable_edge or "
    "pick_writable_profile, which pass over what is not marked, or put "
    f"{TARGET_MARK} in the description of an edge or profile the suite may write to"
)
NO_EDGE_MARKED = (
    f"no edge is marked for this suite: put {TARGET_MARK} in the description of an "
    "edge it may write to"
)
NO_EDGE_FOR_MODULES = (
    f"no edge is marked {REPLACE_MODULES_MARK} as well as {TARGET_MARK}: this test "
    f"deletes and inserts a module of the edge; {REPLACE_MODULES_REMEDY}"
)
NO_PROFILE_MARKED = (
    f"no profile is marked for this suite: put {TARGET_MARK} in the description of "
    f"a profile it may write to, and {WITH_EDGES_MARK} as well if edges are "
    "assigned to it"
)


def synthetic_name() -> str:
    return f"{SYNTHETIC_PREFIX}{uuid.uuid4().hex[:10]}"


def marks_in(description: object) -> frozenset[str]:
    """The marks that are whole tokens of *description*.

    A mark inside a longer token is none.

    A token is a run of letters, digits, underscores, hyphens and slashes, so
    ``pyvelo-it-target_old`` and ``pyvelo-it-target/prod`` hold no mark. Anything
    that is not a string has no marks.
    """
    if not isinstance(description, str):
        return frozenset()
    tokens = set(re.findall(r"[\w/-]+", description))
    return frozenset(mark for mark in _MARKS if mark in tokens)


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------


def redact(path: Path) -> str:
    """*path* with every list and map key hidden but the synthetic names the tests add.

    Keys of keyed lists are the names of segments, rules, networks and links of
    the lab; they must not reach a test report.
    """
    out = ""
    for step in path.steps:
        if isinstance(step, FieldStep):
            out += f".{step.wire}" if out else step.wire
        elif isinstance(step, AtStep):
            out += f"[#{step.index}]"
        else:
            key = step.key
            synthetic = isinstance(key, str) and key.startswith(SYNTHETIC_PREFIX)
            out += f"[{key if synthetic else '*'}]"
    return out or "<root>"


def _mark(edit: Edit) -> str:
    if isinstance(edit, Add) or (isinstance(edit, Set) and edit.before is ABSENT):
        return "+"
    if isinstance(edit, Remove) or (isinstance(edit, Set) and edit.after is ABSENT):
        return "-"
    return "~"


def describe(edits: Sequence[Edit]) -> str:
    """The edits as ``+ added``, ``- removed`` and ``~ changed`` redacted paths."""
    marks = [f"{_mark(e)} {redact(e.path)}" for e in edits]
    return "; ".join(marks) if marks else "no changes"


def check(condition: bool, message: str) -> None:  # noqa: FBT001 (an assert as a function: the condition is what it checks, not a flag)
    """Fail with *message* alone.

    An ``assert`` would print the operands, names included.
    """
    if not condition:
        pytest.fail(message, pytrace=False)


def expect[T](value: object, kind: type[T], what: str) -> T:
    """*value* as a *kind*; fail with *what* alone.

    An ``isinstance`` assert prints the value.
    """
    if not isinstance(value, kind):
        pytest.fail(f"{what} is a {type(value).__name__}", pytrace=False)
    return value


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EdgeLayout:
    """One edge of the lab as it was found: IDs for the tests, no names."""

    index: int
    edge_id: int
    configuration_id: int
    profile_id: int
    edge: EdgeConfiguration
    profile: EnterpriseConfigurationProfile
    marks: frozenset[str] = frozenset()

    @property
    def target(self) -> bool:
        """Whether the owner marked the edge as one the suite may write to."""
        return TARGET_MARK in self.marks

    @property
    def replace_modules(self) -> bool:
        """Whether the suite may also delete and insert modules of the edge."""
        return self.target and REPLACE_MODULES_MARK in self.marks

    def has(self, name: ConfigurationModuleName) -> bool:
        return find_module(self.edge, name) is not None


@dataclass(frozen=True)
class ProfileEntry:
    """One profile of the lab.

    Its ID, its marks and how many edges are assigned to it.
    """

    profile_id: int
    marks: frozenset[str] = frozenset()
    edge_count: int | None = None
    """``None`` where the Orchestrator did not say: counted as edges assigned."""

    @property
    def target(self) -> bool:
        """Whether the profile is a target: marked, and fit to be written.

        Fit means either with no edge assigned or marked to be written with edges.
        """
        return TARGET_MARK in self.marks and (
            self.edge_count == 0 or WITH_EDGES_MARK in self.marks
        )


def find_module(
    config: EdgeConfiguration | EnterpriseConfigurationProfile,
    name: ConfigurationModuleName | str,
) -> AnyStoredModule | None:
    if config.modules is MISSING:
        return None
    return next((m for m in config.modules if m.name == name), None)


async def read_stack(
    client: VcoClient, edge_id: int, enterprise_id: int | None
) -> tuple[EdgeConfiguration, EnterpriseConfigurationProfile]:
    """The edge's own configuration, then the profile it inherits from."""
    request = GetEdgeConfigurationStack(edge_id=edge_id)
    if enterprise_id is not None:
        request.enterprise_id = enterprise_id
    stack = await client.get_edge_configuration_stack(request)
    return stack[0], stack[1]


async def read_profile(
    client: VcoClient, profile_id: int, enterprise_id: int | None
) -> EdgeConfiguration | EnterpriseConfigurationProfile:
    request = GetConfiguration(id_=profile_id, with_=[GetConfigurationWith.MODULES])
    if enterprise_id is not None:
        request.enterprise_id = enterprise_id
    return await client.get_configuration(request)


LAB_LIMIT = 50
"""At most this many edges, and this many profiles, are read and swept."""


async def list_edges(
    client: VcoClient, enterprise_id: int | None
) -> list[tuple[int, frozenset[str]]]:
    """The ID of each edge, with the marks in its description."""
    edges = await client.get_enterprise_edges(
        GetEnterpriseEdges(enterprise_id=enterprise_id or MISSING),
        filters=EVERY_EDGE_STATE,
    )
    return [(e.id_, marks_in(e.description)) for e in edges if isinstance(e.id_, int)][
        :LAB_LIMIT
    ]


async def list_profiles(
    client: VcoClient, enterprise_id: int | None
) -> list[ProfileEntry]:
    """Each profile, with the marks in its description.

    And the number of edges assigned.
    """
    profiles = await client.get_enterprise_configurations(
        GetEnterpriseConfigurations(
            enterprise_id=enterprise_id or MISSING,
            with_=[GetEnterpriseConfigurationsWith.EDGE_COUNT],
        )
    )
    return [
        ProfileEntry(
            p.id_,
            marks_in(p.description),
            p.edge_count if isinstance(p.edge_count, int) else None,
        )
        for p in profiles
        if isinstance(p.id_, int)
    ][:LAB_LIMIT]


class LiveSuiteError(Exception):
    """The base of the suite's own errors.

    A message of one names no entity of the lab.
    """


class LabUnreadableError(LiveSuiteError):
    """An edge of the lab does not load; the message names no entity."""


def _unreadable(index: int, exc: ValidationError) -> LabUnreadableError:
    """A ``ValidationError`` as the error types alone: its input is lab data."""
    kinds = sorted({str(error["type"]) for error in exc.errors()})
    return LabUnreadableError(
        f"edge #{index} does not load: {exc.error_count()} validation error(s) "
        f"of type {', '.join(kinds)}"
    )


async def discover_layouts(
    client: VcoClient, enterprise_id: int | None
) -> list[EdgeLayout]:
    """Every edge, with its configuration stack as the models read it.

    An edge that does not load raises ``LabUnreadableError``: a lab that this suite
    cannot read is not a lab it can test.
    """
    layouts: list[EdgeLayout] = []
    for index, (edge_id, marks) in enumerate(await list_edges(client, enterprise_id)):
        try:
            edge, profile = await read_stack(client, edge_id, enterprise_id)
        except ValidationError as exc:
            raise _unreadable(index, exc) from None
        if not isinstance(edge.id_, int) or not isinstance(profile.id_, int):
            continue
        layouts.append(
            EdgeLayout(
                index=index,
                edge_id=edge_id,
                configuration_id=edge.id_,
                profile_id=profile.id_,
                edge=edge,
                profile=profile,
                marks=marks,
            )
        )
    return layouts


@dataclass(frozen=True)
class Lab:
    """What the Orchestrator has, as found by one read of every edge and profile."""

    client: VcoClient
    enterprise_id: int | None
    layouts: list[EdgeLayout]
    profiles: list[ProfileEntry]

    @property
    def profile_ids(self) -> list[int]:
        """Every profile, marked or not: the read-only sweeps read them all."""
        return [entry.profile_id for entry in self.profiles]

    @property
    def targets(self) -> list[EdgeLayout]:
        """The edges the owner marked as ones the suite may write to."""
        return [layout for layout in self.layouts if layout.target]

    def edge_site(self, layout: EdgeLayout, name: ConfigurationModuleName) -> Site:
        return edge_site(self.client, layout, name, self.enterprise_id)

    def profile_site(self, profile_id: int, name: ConfigurationModuleName) -> Site:
        target = any(
            entry.target for entry in self.profiles if entry.profile_id == profile_id
        )
        return profile_site(
            self.client, profile_id, name, self.enterprise_id, target=target
        )

    def require_edge_targets(
        self, *, replace_modules: bool = False
    ) -> list[EdgeLayout]:
        """The marked edges, once the test may write.

        Else fail or skip the test, saying which mark is missing.

        The opt-in is checked first, so a run that may not write fails or skips
        for that and never for an unmarked lab. With *replace_modules*, some
        marked edge must also be marked for deleting and inserting modules.
        """
        require_writes(run_of(self.client))
        targets = self.targets
        if not targets:
            pytest.skip(NO_EDGE_MARKED)
        if replace_modules and not any(layout.replace_modules for layout in targets):
            pytest.skip(NO_EDGE_FOR_MODULES)
        return targets

    def edges_with(
        self,
        name: ConfigurationModuleName,
        suitable: Callable[[AnyStoredModule], bool] = lambda _: True,
        *,
        replace_modules: bool = False,
    ) -> list[EdgeLayout]:
        """The marked edges whose own configuration has a *name* module.

        One that is *suitable*.

        With *replace_modules*, only those marked for deleting and inserting modules.
        """
        found: list[EdgeLayout] = []
        for layout in self.targets:
            if replace_modules and not layout.replace_modules:
                continue
            module = find_module(layout.edge, name)
            if module is not None and suitable(module):
                found.append(layout)
        return found

    def edges_lacking(self, name: ConfigurationModuleName) -> list[EdgeLayout]:
        """The edges marked for deleting and inserting modules.

        Their own configuration has no *name* module.
        """
        return [
            layout
            for layout in self.targets
            if layout.replace_modules and find_module(layout.edge, name) is None
        ]

    async def _first_that_takes_a_write(
        self, layouts: Sequence[EdgeLayout], name: ConfigurationModuleName
    ) -> tuple[EdgeLayout | None, list[str]]:
        """The first marked one of *layouts* whose *name* module takes a write.

        And the refusal of each one tried before it.
        """
        refusals: list[str] = []
        for layout in layouts:
            if not layout.target:
                continue
            refusal = await own_data_refusal(self.edge_site(layout, name))
            if refusal is None:
                return layout, refusals
            refusals.append(refusal)
        return None, refusals

    async def first_writable(
        self, layouts: Sequence[EdgeLayout], name: ConfigurationModuleName
    ) -> EdgeLayout | None:
        """The first of *layouts* that is marked and whose *name* module takes a write.

        ``None`` when none does. An error of the write other than the
        Orchestrator's validation error is raised.
        """
        require_writes(run_of(self.client))
        layout, _ = await self._first_that_takes_a_write(layouts, name)
        return layout

    async def first_writable_or_fail(
        self, layouts: Sequence[EdgeLayout], name: ConfigurationModuleName
    ) -> EdgeLayout | None:
        """``first_writable``, but the test fails where every marked edge refuses.

        That is where *layouts* has marked edges and every one refuses.

        ``None`` only when none of *layouts* is marked: there was nothing to try.
        """
        require_writes(run_of(self.client))
        layout, refusals = await self._first_that_takes_a_write(layouts, name)
        if layout is None and refusals:
            _none_takes_a_write("edge", name, refusals)
        return layout

    async def pick_writable_edge(
        self,
        name: ConfigurationModuleName,
        suitable: Callable[[AnyStoredModule], bool] = lambda _: True,
        what: str = "",
        *,
        replace_modules: bool = False,
    ) -> EdgeLayout:
        """The first marked edge whose module takes a write.

        Skip the test where none is a candidate, fail it where all refuse.

        With *replace_modules*, the edge must also be marked for deleting and
        inserting modules.
        """
        self.require_edge_targets(replace_modules=replace_modules)
        found = self.edges_with(name, suitable, replace_modules=replace_modules)
        if not found:
            pytest.skip(f"no marked edge has a {name.value} module {what or 'to use'}")
        layout = await self.first_writable_or_fail(found, name)
        assert layout is not None  # every edge of *found* is marked
        return layout

    async def pick_writable_profile(
        self,
        name: ConfigurationModuleName,
        suitable: Callable[[AnyStoredModule], bool] = lambda _: True,
        what: str = "",
    ) -> int:
        """The ID of the first marked profile with such a module that takes a write.

        Skip the test where none is a candidate, fail it where all refuse.
        """
        require_writes(run_of(self.client))
        targets = [entry.profile_id for entry in self.profiles if entry.target]
        if not targets:
            pytest.skip(NO_PROFILE_MARKED)
        refusals: list[str] = []
        for profile_id in targets:
            config = await read_profile(self.client, profile_id, self.enterprise_id)
            module = find_module(config, name)
            if module is None or not suitable(module):
                continue
            refusal = await own_data_refusal(self.profile_site(profile_id, name))
            if refusal is None:
                return profile_id
            refusals.append(refusal)
        if refusals:
            _none_takes_a_write("profile", name, refusals)
        pytest.skip(f"no marked profile has a {name.value} module {what or 'to use'}")


def _none_takes_a_write(
    kind: str, name: ConfigurationModuleName, refusals: Sequence[str]
) -> NoReturn:
    """Fail the test: each marked *kind* it could write to refused a write.

    Each refused a write of its own data.
    """
    pytest.fail(
        f"none of the {len(refusals)} marked {kind}(s) with a suitable {name.value} "
        f"module takes a write of its own data ({'; '.join(refusals)}): the modules "
        "are not valid as they stand, or the update path is broken",
        pytrace=False,
    )


def _shown_field(path: str) -> str:
    """*path* of a refusal with every bracket but an index hidden.

    Names in brackets are the lab's.
    """
    shown = re.sub(
        r"\[([^\]]*)\]", lambda m: m.group(0) if m.group(1).isdigit() else "[*]", path
    )
    return shown if re.fullmatch(r"[\w.\[\]*]*", shown) else "*"


def _found_codes(exc: VcoOperationError) -> list[tuple[str, str]]:
    """The code and the field of each error in the refusal's data.

    Nothing of its text or messages.

    A refusal with no such data has none: its text can hold names of the lab in
    any form, brackets included.
    """
    data: object = exc.data
    if not isinstance(data, dict):
        return []
    entries = cast("dict[str, object]", data).get("error")
    if not isinstance(entries, list):
        return []
    found: list[tuple[str, str]] = []
    for entry in cast("list[object]", entries):
        if not isinstance(entry, dict):
            continue
        fields = cast("dict[str, object]", entry)
        code, path = fields.get("code"), fields.get("path")
        if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]*", code):
            found.append((code, _shown_field(path) if isinstance(path, str) else ""))
    return found


class DataRefusedError(VcoOperationError):
    """A write the Orchestrator refused with a validation error.

    Its message is the codes alone.
    """


def _states_errors(exc: VcoOperationError) -> bool:
    """Whether the data of *exc* has a non-empty ``error`` list.

    That is the Orchestrator's validation error.
    """
    data: object = exc.data
    if not isinstance(data, dict):
        return False
    entries = cast("dict[str, object]", data).get("error")
    return isinstance(entries, list) and bool(entries)


def _stored_nothing(exc: BaseException, *, unsent: bool) -> bool:
    """Whether a write that raised *exc* is known to have stored nothing.

    So it is where nothing was sent, where the version was refused, and where
    the Orchestrator refused the data with errors it states. Any other failure,
    a cancellation or an interrupt included, may have come after it stored.
    """
    if unsent or isinstance(exc, ConfigConflictError):
        return True
    return isinstance(exc, VcoOperationError) and _states_errors(exc)


_CUT_OFF = (
    httpx2.ReadTimeout,
    httpx2.ReadError,
    httpx2.WriteTimeout,
    httpx2.WriteError,
    httpx2.RemoteProtocolError,
    httpx2.CloseError,
)
"""The transport errors of a request that was on its way, or whose answer was."""

_SERVER_ERROR = 500
"""The first HTTP status that says nothing of what the Orchestrator did."""


def _says_not_inserted(exc: ValidationError) -> bool:
    """Whether the answer that *exc* could not read says that nothing was inserted.

    So it is where the result holds an ``error``, or a row count of 0, in
    place of the new module's ID.
    """
    for entry in exc.errors():
        given: object = entry.get("input")
        if isinstance(given, dict):
            result = cast("dict[str, object]", given)
            if result.get("error") or result.get("rows") == 0:
                return True
    return False


def _left_unanswered(exc: BaseException, *, begun: bool) -> bool:
    """Whether an insert that raised *exc* ended with no answer on what became of it.

    Only then may the Orchestrator hold a module that this run was never told
    of, and only then may a restore take an unknown module for this run's own
    (``LiveRun.take_unanswered``). So this is a list of what counts, and
    whatever is not on it does not:

    * the request was cut off on its way, or its answer was (``_CUT_OFF``);
    * the call was interrupted once it had begun: a cancellation, Ctrl-C, any
      ``BaseException`` that is not an ``Exception``;
    * the answer was an HTTP status of 500 or above;
    * an answer came that cannot be read as the insert's: no result, or a
      result that does not validate and does not itself say that nothing was
      inserted (``_says_not_inserted``).

    Not on it: a call that never began (*begun* is false); a transport error
    that means nothing was transmitted (no connection, no connection free); an
    HTTP status below 500; and every error the Orchestrator answered the
    method with, with or without a list of codes. After any of those a module
    of the name that the run does not know is another writer's, and the
    Orchestrator's error may be its answer to exactly that module.

    This asks more than ``_stored_nothing`` does for an update. There, a wrong
    "may be stored" only skips a comparison of a module the run already owns;
    here, a wrong "may be stored" lets the restore delete or overwrite a
    module the run has never seen.
    """
    if not begun:
        return False
    if isinstance(exc, VcoHttpError):
        return exc.status_code >= _SERVER_ERROR
    if isinstance(exc, ValidationError):
        return not _says_not_inserted(exc)
    return not isinstance(exc, Exception) or isinstance(
        exc, (*_CUT_OFF, VcoEmptyResultError)
    )


def _redacted(exc: VcoOperationError) -> VcoOperationError:
    """*exc* with each error code and field kept and no message.

    ``refusal_codes`` reads it as it reads *exc*.

    A refusal that states its errors in its data is a ``DataRefusedError``; any other
    error stays a plain ``VcoOperationError``.
    """
    errors = [
        {"code": code, "path": field, "message": ""}
        for code, field in _found_codes(exc)
    ]
    if _states_errors(exc):
        return DataRefusedError(
            exc.operation, refusal_codes(exc), code=exc.code, data={"error": errors}
        )
    return VcoOperationError(
        exc.operation, "refused", code=exc.code, data={"error": errors}
    )


def refusal_codes(exc: VcoOperationError) -> str:
    """The error codes and fields of a refusal, from its data.

    Its text and messages name lab entities.
    """
    found = _found_codes(exc)
    return (
        "; ".join(f"{code} {field}".strip() for code, field in found) or "no error code"
    )


# ---------------------------------------------------------------------------
# Writing: the opt-in and the guard
# ---------------------------------------------------------------------------

WRITE_HOST_ENV = "PYVELO_IT_WRITE_HOST"
WRITE_ENTERPRISE_ENV = "PYVELO_IT_WRITE_ENTERPRISE_ID"
HUB_ENV = "PYVELO_IT_HUB"

WRITES_OFF = (
    "live write tests are off: set PYVELO_IT_WRITE_HOST to the host name of the "
    "Orchestrator this suite may write to and PYVELO_IT_WRITE_ENTERPRISE_ID to the "
    "ID of the enterprise, then run again"
)
NOT_MARKED = (
    "this test writes to the Orchestrator and is not marked live_write; "
    "nothing was written; mark the test with @pytest.mark.live_write"
)
OUTSIDE_RESTORING = (
    "a write outside a restoring block; nothing was sent; "
    "make the write inside an `async with restoring(site)` block"
)
NOT_COVERED = (
    "that no open restoring block covers; nothing was sent; open "
    "`restoring(site)` on the module's own site and write inside it"
)
NOT_DELETED_BEFORE = (
    "a second delete of a module this run did not delete inside a restoring "
    "block that is still open on its site; nothing was sent; delete_again only "
    "sends the delete of a module again that an answer to this run said was "
    "deleted, and only inside the block it was deleted in, so delete it first "
    "with delete_module and call delete_again inside the same restoring block"
)
NOT_INSERTABLE = (
    "which the suite could not put back, as it inserts only a firewall or a "
    "QoS module; nothing was sent; delete only a firewall or a QoS module, and "
    "change any other module with an update inside its restoring block"
)
NOT_DELETABLE = (
    "which the suite could not delete again, as it deletes only a firewall or a "
    "QoS module; nothing was sent; insert only a firewall or a QoS module, and "
    "change any other module with an update inside its restoring block"
)
INSERTABLE = (ConfigurationModuleName.FIREWALL, ConfigurationModuleName.QOS)
"""The modules ``insert_module`` inserts: the only ones the suite deletes."""


NO_HUB = (
    f"no hub is named for this suite: set {HUB_ENV} to the logical ID of an Edge "
    "or a hub cluster of the enterprise that this suite may make a hub of a "
    "marked profile, and remove again"
)
HUB_NOT_A_LOGICAL_ID = (
    f"{HUB_ENV} is not a logical ID; nothing was written; set it to the logical "
    "ID of the Edge or the hub cluster, in the form 8-4-4-4-12 hexadecimal digits"
)
HUB_NOT_FOUND = (
    f"{HUB_ENV} names no Edge and no hub cluster of the enterprise this run "
    "addresses (an Edge that is a member of a cluster is no hub of its own: name "
    "the cluster); nothing was written; set it to the logical ID of one that exists"
)
ROLE_CALL_NOT_ADMITTED = (
    "a role call of a hub, which is not a write the suite may send here; nothing "
    f"was sent; call admit_hub first, which reads {HUB_ENV}, inside the test"
)
ROLE_CALL_NOT_COVERED = (
    "a role call of a hub for a profile and module that no open restoring block "
    "covers, or whose profile is not marked "
    f"{TARGET_MARK}; nothing was sent; open `restoring(site)` on the device "
    "settings module of a marked profile and send the call inside it"
)
ROLE_CALL_NOT_THE_HUB = (
    f"a role call of a hub for an Edge or a cluster that {HUB_ENV} does not "
    "name; nothing was sent; the suite makes only that hub, and an Edge's role "
    "call takes an Edge ID, a cluster's a cluster ID"
)


class WritesRefusedError(LiveSuiteError):
    """A write the suite will not send; the message says why and names no entity."""


@dataclass(frozen=True)
class WriteAccess:
    """Whether this run may write, and the refusal to show when it may not."""

    granted: bool = False
    refusal: str = WRITES_OFF
    misconfigured: bool = False
    """The opt-in is set and wrong: the test fails, where an unset one skips it."""


class EnterpriseId(VcoModel):
    """The one field of an enterprise that the opt-in is checked against."""

    id_: Annotated[int, Alias("id")]


_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?")


def _host_name(host: str) -> str:
    """*host* without white space or a last dot, in lower case."""
    return host.strip().removesuffix(".").lower()


def _refused(reason: str, remedy: str) -> WriteAccess:
    return WriteAccess(
        granted=False,
        refusal=f"writes refused: {reason}; nothing was written; {remedy}",
        misconfigured=True,
    )


async def check_write_access(  # noqa: C901, PLR0911 (existing: split it when it next changes)
    client: VcoClient,
    enterprise_id: int | None,
    environ: Mapping[str, str] | None = None,
) -> WriteAccess:
    """Whether the two opt-in variables name the host and the enterprise of *client*.

    The host is compared with the one the client is connected to; the
    enterprise by asking the Orchestrator which enterprise the requests with
    *enterprise_id* address. Nothing is asked before the host matches. No
    message holds the host, the token or an ID.
    """
    variables = os.environ if environ is None else environ
    host = _host_name(variables.get(WRITE_HOST_ENV, ""))
    enterprise = variables.get(WRITE_ENTERPRISE_ENV, "").strip()
    if not host and not enterprise:
        return WriteAccess()
    if not host or not enterprise:
        return _refused(
            f"{WRITE_HOST_ENV} and {WRITE_ENTERPRISE_ENV} must both be set",
            "set the one that is missing, or unset the other to turn writes off",
        )
    if not re.fullmatch(r"[0-9]+", enterprise):
        return _refused(
            f"{WRITE_ENTERPRISE_ENV} is not a whole number",
            "set it to the ID of the enterprise, in digits",
        )
    if not _HOST.fullmatch(host):
        return _refused(
            f"{WRITE_HOST_ENV} must be a host name alone, with no scheme, port, "
            "path or user",
            "set it to the host name VCO_HOST names, and nothing else",
        )
    connected = _host_name(client._http_client().base_url.host)  # pyright: ignore[reportPrivateUsage]
    if host != connected:
        return _refused(
            f"{WRITE_HOST_ENV} does not name the Orchestrator this run is connected to",
            "set it to the host name VCO_HOST names, or point VCO_HOST at the "
            "Orchestrator you mean to write to",
        )
    try:
        addressed = await client.portal(
            "enterprise/getEnterprise",
            GetEnterprise(
                enterprise_id=enterprise_id if enterprise_id is not None else MISSING
            ),
            EnterpriseId,
        )
    except VcoOperationError as exc:
        return _refused(
            "the enterprise this run addresses could not be read from the "
            f"Orchestrator ({refusal_codes(exc)})",
            "set VCO_ENTERPRISE_ID if the token is not an enterprise's own",
        )
    except VcoHttpError as exc:
        return _refused(
            "the enterprise this run addresses could not be read from the "
            f"Orchestrator (HTTP {exc.status_code})",
            "check that VCO_HOST names an Orchestrator that answers and that "
            "VCO_TOKEN is accepted by it, then run again",
        )
    except VcoEmptyResultError:
        return _refused(
            "the enterprise this run addresses could not be read from the "
            "Orchestrator (no answer)",
            "set VCO_ENTERPRISE_ID if the token is not an enterprise's own",
        )
    except ValidationError:
        return _refused(
            "the enterprise this run addresses could not be read from the "
            "Orchestrator (the answer has no ID)",
            "check that VCO_HOST names an Orchestrator and that the token may "
            "read its enterprise",
        )
    if addressed.id_ != int(enterprise):
        return _refused(
            f"{WRITE_ENTERPRISE_ENV} is not the enterprise this run addresses",
            "set it to the ID of the enterprise the token belongs to, or that "
            "VCO_ENTERPRISE_ID names",
        )
    return WriteAccess(granted=True, refusal="")


@dataclass
class _Writer:
    """Whether the test running is a writer, set by ``writer_test``."""

    marked: bool = False
    """Whether the test now running is marked ``live_write``; false outside
    ``writer_test``.
    """


_writer = _Writer()


@contextmanager
def writer_test(*, marked: bool) -> Generator[None]:
    """For the length of the block, the test running is a writer or is not.

    *marked* says which.
    """
    before = _writer.marked
    _writer.marked = marked
    try:
        yield
    finally:
        _writer.marked = before


_UNKNOWN: object = object()
"""In ``LiveRun.seen``: the Orchestrator answered a write without the module row, or the
answer is lost.
"""


type Block = tuple[Site, int | None]
"""An open ``restoring`` block: its site, and the ID of the module it found there."""


type ObjectFamily = Literal["service", "object_group", "segment"]

OBJECT_WRITES: dict[ObjectFamily, tuple[str, str, str]] = {
    "service": (
        "insert_enterprise_service",
        "update_enterprise_service",
        "delete_enterprise_service",
    ),
    "object_group": (
        "insert_object_group",
        "update_object_group",
        "delete_object_group",
    ),
    "segment": (
        "insert_enterprise_network_segment",
        "update_enterprise_network_segment",
        "delete_enterprise_network_segment",
    ),
}


def _camel(method: str) -> str:
    first, *rest = method.split("_")
    return first + "".join(part.capitalize() for part in rest)


def _synthetic(name: object) -> bool:
    return isinstance(name, str) and name.startswith(SYNTHETIC_PREFIX)


@dataclass(frozen=True)
class HubTarget:
    """The hub ``PYVELO_IT_HUB`` names: its kind and the ID a role call takes."""

    kind: Literal["edge", "cluster"]
    id_: int
    """The Edge ID or the cluster ID: the ``id`` of the hub's role calls."""
    logical_id: uuid.UUID
    """The logical ID the variable holds: how a patch names the hub."""


@dataclass
class LiveRun:
    """What one client may write, and what it has open to write: the guard's state."""

    access: WriteAccess = field(default_factory=WriteAccess)
    hub: HubTarget | None = None
    """The hub the role calls may be sent for, set by ``admit_hub``."""
    open: list[Block] = field(default_factory=list[Block])
    """The open ``restoring`` blocks, the innermost last."""
    inserted: dict[int, Block] = field(default_factory=dict[int, Block])
    """The ID of each module a block's test inserted, with the block that was open for
    it.
    """
    deleted: dict[int, Block] = field(default_factory=dict[int, Block])
    """The ID of each module this run deleted (an answer said so), with the block
    the delete was sent in: the outermost one that was open on the module.
    ``delete_again`` sends a second delete only while that block is open.
    """
    maybe_deleted: dict[int, Block] = field(default_factory=dict[int, Block])
    """The ID of each module this run sent a delete for that no answer said was
    deleted, with its block as in ``deleted``: it may be there or gone. An ID
    leaves when a restore sees the module still there, and when that block
    closes: past it, a module that is gone was not deleted by anything this run
    still has open.
    """
    unanswered_inserts: list[Block] = field(default_factory=list[Block])
    """The block of each insert that ended with no answer on what became of it
    (``_left_unanswered`` says which failures those are, and no other failed
    insert is kept): the innermost one that was open on its configuration and
    module name. Such an insert may have left a module whose ID this run was never
    told, and the restore of that block takes one for this run's own
    (``take_unanswered``). An entry goes when its block closes: a module that a
    later block finds there is not known to be this run's.
    """
    enterprise_id: int | None = None
    target_profiles: dict[int, int] = field(default_factory=dict[int, int])
    marked_edges: set[int] = field(default_factory=set[int])
    edges: set[int] = field(default_factory=set[int])
    profiles: set[int] = field(default_factory=set[int])
    objects: set[tuple[ObjectFamily, int]] = field(
        default_factory=set[tuple[ObjectFamily, int]]
    )
    sent: int = 0
    """How many portal calls that are not reads the client has begun: a write that
    raised with this unchanged sent nothing.
    """
    seen: dict[int, object] = field(default_factory=dict[int, object])
    """Each module's raw data as the Orchestrator last answered this run's write with,
    or ``_UNKNOWN``.
    """
    noted: list[str] = field(default_factory=list[str])

    def _check_may_write(self) -> None:
        if not _writer.marked:
            raise WritesRefusedError(NOT_MARKED)
        if not self.access.granted:
            raise WritesRefusedError(self.access.refusal)
        if not self.open:
            raise WritesRefusedError(OUTSIDE_RESTORING)

    def _may_write_own(self) -> bool:
        return _writer.marked and self.access.granted

    def may_create_edge(self, request: CreateEdge) -> bool:
        return (
            self._may_write_own()
            and _synthetic(request.name)
            and (
                request.configuration_id in self.target_profiles
                or request.configuration_id in self.profiles
            )
        )

    def may_delete_edge(self, request: DeleteEdge) -> bool:
        return self._may_write_own() and request.id_ in self.edges

    def may_role_call_edge(self, request: EnableEdgeHub | DisableEdgeHub) -> bool:
        return self._may_write_own() and (
            (
                request.id_ in self.edges
                and self.target_profiles.get(request.configuration_id)
                == request.module_id
            )
            or (
                request.id_ in self.marked_edges
                and self._settings_open(request.configuration_id, request.module_id)
            )
        )

    def _own_enterprise(self, request: object) -> bool:
        held = getattr(request, "enterprise_id", MISSING)
        return held == (MISSING if self.enterprise_id is None else self.enterprise_id)

    def may_create_profile(self, request: CreateProfile) -> bool:
        return (
            self._may_write_own()
            and _synthetic(request.name)
            and self._own_enterprise(request)
        )

    def may_delete_profile(self, request: DeleteConfiguration) -> bool:
        return self._may_write_own() and request.id_ in self.profiles

    def may_insert_object(self, request: object) -> bool:
        return (
            self._may_write_own()
            and _synthetic(getattr(request, "name", MISSING))
            and self._own_enterprise(request)
            and getattr(request, "edge_id", MISSING) is MISSING
        )

    def may_change_object(
        self, family: ObjectFamily, object_id: object, name: object = MISSING
    ) -> bool:
        return (
            self._may_write_own()
            and isinstance(object_id, int)
            and (family, object_id) in self.objects
            and (name is MISSING or _synthetic(name))
        )

    def _settings_open(self, configuration_id: int, module_id: int) -> bool:
        return any(
            site.profile
            and site.target
            and site.name == ConfigurationModuleName.DEVICE_SETTINGS
            and site.configuration_id == configuration_id
            and found == module_id
            for site, found in self.open
        )

    def _covers(self, module_id: int) -> bool:
        """Whether an open block found module *module_id* or inserted it."""
        found = {module for _, module in self.open if module is not None}
        return module_id in found or module_id in self.inserted

    def _blocks_of(self, module_id: int) -> list[Block]:
        """The open blocks that found module *module_id*, or inserted it.

        The outermost first.
        """
        inserter = self.inserted.get(module_id)
        return [
            block for block in self.open if block[1] == module_id or block is inserter
        ]

    def _is_open(self, block: Block) -> bool:
        return any(block is other for other in self.open)

    def block_for(self, configuration_id: int, name: str) -> Block | None:
        """The innermost open block on that configuration's *name* module."""
        return next(
            (
                block
                for block in reversed(self.open)
                if block[0].configuration_id == configuration_id
                and block[0].name.value == name
            ),
            None,
        )

    def _known(self) -> set[int]:
        """The ID of every module this run has found, inserted or deleted.

        ``seen`` holds each module a block found or inserted, from then until
        an answer says that it is deleted, and ``deleted`` holds it from then
        on: neither forgets a module when its block closes.
        """
        found = {module for _, module in self.open if module is not None}
        return found.union(self.seen, self.inserted, self.deleted, self.maybe_deleted)

    def take_unanswered(
        self, block: Block, module_id: int, beside: Iterable[int]
    ) -> None:
        """Take module *module_id*, which the restore of *block* found, as this run's.

        That is, as one *block* inserted, where an insert that got no answer
        can have left it. *beside* holds the IDs of the modules of the name
        that were there when the block opened and that the block did not find
        (``Original.beside``). The module is taken where all of this holds:

        * *block* sent an insert that ended with no answer on what became of
          it (``unanswered_inserts``);
        * where the block found a module, this run removed that one: an
          answer said it was deleted, or a delete of it was sent and not
          answered as done (``deleted``, ``maybe_deleted``). With the found
          module not deleted by this run, another module in its place is
          another writer's doing, and a second one beside it is not undone by
          writing the original over it;
        * its ID is greater than every module ID this run has found, inserted
          or deleted, and than each of *beside*. The Orchestrator numbers
          modules upward, so a module that insert stored is newer than all
          that were there before it. The test is made when the restore runs,
          so an ID the run learned after that insert counts as well: the
          module is then left alone, though it may be the run's.

        The module is then one the block inserted, and what it holds is not
        known (``inserted``, ``seen``). Otherwise no record changes.

        Nothing here tells that module from one another writer inserted there
        while the block was open: that no one did is taken on trust.
        """
        if not any(block is other for other in self.unanswered_inserts):
            return
        found = block[1]
        removed = found in self.deleted or found in self.maybe_deleted
        if found is not None and not removed:
            return
        if any(module_id <= known for known in self._known().union(beside)):
            return
        self.inserted[module_id] = block
        self.seen[module_id] = _UNKNOWN

    def close(self, block: Block) -> None:
        """Take *block* out of the open ones.

        And with it the modules it inserted, the ones it may have deleted, and
        its inserts that got no answer.
        """
        self.open[:] = [b for b in self.open if b is not block]
        self.unanswered_inserts[:] = [
            b for b in self.unanswered_inserts if b is not block
        ]
        for record in (self.inserted, self.maybe_deleted):
            for module_id in [m for m, b in record.items() if b is block]:
                del record[module_id]

    def check_update(self, module_id: int) -> None:
        """Raise ``WritesRefusedError`` unless the update of *module_id* is allowed.

        It is allowed where a block will put it back.
        """
        self._check_may_write()
        if not self._covers(module_id):
            raise WritesRefusedError(f"an update of a module {NOT_COVERED}")

    def check_replace(self, configuration_id: int, name: str, what: str) -> None:
        """Raise ``WritesRefusedError`` unless an open block is on that module.

        The module is that configuration's *name* module.

        *what* is ``"an insert"`` or ``"a delete"``. The block's site must also
        be one marked for deleting and inserting modules.
        """
        self._check_may_write()
        blocks = [
            block
            for block in self.open
            if block[0].configuration_id == configuration_id
            and block[0].name.value == name
        ]
        if not blocks:
            raise WritesRefusedError(f"{what} of a {name} module {NOT_COVERED}")
        if not any(site.replace_modules for site, _ in blocks):
            raise WritesRefusedError(
                f"{what} of a {name} module of an edge that is not marked "
                f"{REPLACE_MODULES_MARK}; nothing was sent; {REPLACE_MODULES_REMEDY}"
            )

    def check_role_call(
        self,
        kind: Literal["edge", "cluster"],
        configuration_id: int,
        module_id: int,
        target_id: int,
    ) -> None:
        """Raise ``WritesRefusedError`` unless a block covers the role call.

        The call must be for the named hub on a marked profile a block covers.

        *kind* is the kind of hub the call is for, *target_id* its ``id``, and
        *configuration_id* and *module_id* the profile and its device settings
        module. A block must be open on that module of a profile marked as a
        target (``Site.profile``), found by ID.
        """
        self._check_may_write()
        if self.hub is None:
            raise WritesRefusedError(ROLE_CALL_NOT_ADMITTED)
        if not self._settings_open(configuration_id, module_id):
            raise WritesRefusedError(ROLE_CALL_NOT_COVERED)
        if (kind, target_id) != (self.hub.kind, self.hub.id_):
            raise WritesRefusedError(ROLE_CALL_NOT_THE_HUB)

    def check_insert(self, configuration_id: int, name: str) -> None:
        """Raise ``WritesRefusedError`` unless a *name* module may be inserted there.

        A block must be open on that configuration's *name* module, on a site
        marked for deleting and inserting modules (``check_replace``), and the
        module must be a firewall or a QoS module: the two the suite deletes
        (``check_own_delete``), so the two it can take away again.
        """
        self.check_replace(configuration_id, name, "an insert")
        if name not in {insertable.value for insertable in INSERTABLE}:
            raise WritesRefusedError(f"an insert of a {name} module, {NOT_DELETABLE}")

    def check_delete(self, configuration_id: int, name: str, module_id: int) -> None:
        """Raise ``WritesRefusedError`` unless a block is on that module.

        *module_id* must be one it found or inserted, too.
        """
        self.check_replace(configuration_id, name, "a delete")
        if not self._covers(module_id):
            raise WritesRefusedError(f"a delete of a {name} module {NOT_COVERED}")

    def check_own_delete(self, module_id: int) -> Block:
        """Raise ``WritesRefusedError`` unless a block covers the delete of *module_id*.

        This is the check of the client's own delete, whose request names the
        module by ID alone. An open block must have found that ID, or have been
        open as this run inserted it, so that the ID is known to be that
        configuration's module of that name; the module must be a firewall or
        a QoS module, the two the suite can insert again; and that same block's
        site must be one marked for deleting and inserting modules.
        Returns the outermost such block: the one the run's records keep the
        delete with.
        """
        self._check_may_write()
        blocks = self._blocks_of(module_id)
        if not blocks:
            raise WritesRefusedError(f"a delete of a module {NOT_COVERED}")
        site = blocks[0][0]
        if site.name not in INSERTABLE:
            raise WritesRefusedError(
                f"a delete of a {site.name.value} module, {NOT_INSERTABLE}"
            )
        if not any(block[0].replace_modules for block in blocks):
            raise WritesRefusedError(
                f"a delete of a {site.name.value} module of an edge that is not "
                f"marked {REPLACE_MODULES_MARK}; nothing was sent; "
                f"{REPLACE_MODULES_REMEDY}"
            )
        return blocks[0]

    def check_delete_again(
        self, configuration_id: int, name: str, module_id: int
    ) -> None:
        """Raise ``WritesRefusedError`` unless *module_id* may be sent one more delete.

        A block must be open on that configuration's *name* module, on a site
        marked for deleting and inserting modules, and an answer to this run
        must have said that the module was deleted inside a block on that
        module that is still open.
        """
        self.check_replace(configuration_id, name, "a delete")
        block = self.deleted.get(module_id)
        if (
            block is None
            or not self._is_open(block)
            or block[0].configuration_id != configuration_id
            or block[0].name.value != name
        ):
            raise WritesRefusedError(NOT_DELETED_BEFORE)


def require_writes(run: LiveRun) -> None:
    """Fail where the test may not write, skip where this run may not, else return."""
    if not _writer.marked:
        pytest.fail(NOT_MARKED, pytrace=False)
    if run.access.misconfigured:
        pytest.fail(run.access.refusal, pytrace=False)
    if not run.access.granted:
        pytest.skip(run.access.refusal)


_READ = re.compile(r"(get|list|is)[A-Z]")
_READS_TOO: Final = frozenset({"enterprise/decodeEnterpriseKey"})


def _is_read(method: str) -> bool:
    return method in _READS_TOO or bool(_READ.match(method.rsplit("/", 1)[-1]))


_sending: ContextVar[str | None] = ContextVar("live_support_sending", default=None)
"""The one write method the code now running has checked and may send."""


@contextmanager
def _sends(method: str) -> Generator[None]:
    """For the length of the block, the client may send *method*.

    The caller has checked the write.
    """
    token = _sending.set(method)
    try:
        yield
    finally:
        _sending.reset(token)


def check_call(method: str) -> None:
    """Raise ``WritesRefusedError`` for a portal call that is not a read.

    A write already checked is not refused either.

    A read is a method whose name, after its namespace, starts with ``get``,
    ``list`` or ``is``, or ``enterprise/decodeEnterpriseKey``, which changes
    nothing. A write passes only from the code that checked it:
    ``update_configuration_module``, ``insert_configuration_module`` and
    ``delete_configuration_module`` as ``run_of`` guards them (``delete_module``
    and ``delete_again`` send through the last), and the twelve role calls of
    a hub as ``run_of`` guards them (``ROLE_CALLS``).
    """
    if _is_read(method) or _sending.get() == method:
        return
    raise WritesRefusedError(
        f"a call to {method}, which is not a read and is not a write the suite "
        "checks; nothing was sent; the live suite writes only module updates, "
        "inserts and deletes, and the role calls of the hub it admitted, each "
        "through the client's own methods (a delete through delete_module too) "
        "and inside a restoring block, and the edges, profiles and objects named "
        "for the suite that it makes and removes, so leave this call out of a "
        "live test"
    )


_RUNS: weakref.WeakKeyDictionary[VcoClient, LiveRun] = weakref.WeakKeyDictionary()


def _checked_call(
    original: Callable[..., Awaitable[Any]], run: LiveRun
) -> Callable[..., Awaitable[Any]]:
    """*original*, a portal method that takes the method string first.

    ``check_call`` runs before it.

    A write that passes is counted in ``run.sent``.
    """

    async def checked(method: str, *args: Any, **kwargs: Any) -> Any:
        check_call(method)
        if not _is_read(method):
            run.sent += 1
        return await original(method, *args, **kwargs)

    return checked


ROLE_CALLS: dict[str, tuple[str, Literal["edge", "cluster"]]] = {
    "enable_edge_hub": ("edge/enableEdgeForEdgeHub", "edge"),
    "enable_edge_to_edge_bridge": ("edge/enableEdgeForEdgeToEdgeBridge", "edge"),
    "enable_edge_backhaul": ("edge/enableEdgeForBackHaul", "edge"),
    "disable_edge_hub": ("edge/disableEdgeForEdgeHub", "edge"),
    "disable_edge_to_edge_bridge": ("edge/disableEdgeForEdgeToEdgeBridge", "edge"),
    "disable_edge_backhaul": ("edge/disableEdgeForBackHaul", "edge"),
    "enable_cluster_hub": ("enterprise/enableClusterForEdgeHub", "cluster"),
    "enable_cluster_to_edge_bridge": (
        "enterprise/enableClusterForEdgeToEdgeBridge",
        "cluster",
    ),
    "enable_cluster_backhaul": ("enterprise/enableClusterForBackHaul", "cluster"),
    "disable_cluster_hub": ("enterprise/disableClusterForEdgeHub", "cluster"),
    "disable_cluster_to_edge_bridge": (
        "enterprise/disableClusterForEdgeToEdgeBridge",
        "cluster",
    ),
    "disable_cluster_backhaul": ("enterprise/disableClusterForBackHaul", "cluster"),
}
"""The twelve role calls of a hub: each client method, with its portal method and the
kind of hub it is for.
"""


def _guarded_role_call(
    run: LiveRun,
    original: Callable[..., Awaitable[Any]],
    method: str,
    kind: Literal["edge", "cluster"],
) -> Callable[..., Awaitable[Any]]:
    """*original*, a role call of the client, checked before it is sent.

    ``LiveRun.check_role_call`` checks it.

    A call that passes may send *method* (``_sends``), and the portal counts
    the send in ``run.sent``. A refusal of the Orchestrator carries its codes
    alone.
    """

    async def guarded(request: Any) -> Any:
        if not (method in EDGE_PROBE_CALLS and run.may_role_call_edge(request)):
            run.check_role_call(
                kind, request.configuration_id, request.module_id, request.id_
            )
        try:
            with _sends(method):
                return await original(request)
        except VcoOperationError as exc:
            raise _redacted(exc) from None

    return guarded


EDGE_PROBE_CALLS = frozenset(
    {"edge/enableEdgeForEdgeHub", "edge/disableEdgeForEdgeHub"}
)


def _guarded_own[R, A](
    original: Callable[[R], Awaitable[A]],
    method: str,
    admit: Callable[[R], bool],
    made: Callable[[R, A], None],
) -> Callable[[R], Awaitable[A]]:
    async def guarded(request: R) -> A:
        if not admit(request):
            return await original(request)
        try:
            with _sends(method):
                answer = await original(request)
        except VcoOperationError as exc:
            raise _redacted(exc) from None
        made(request, answer)
        return answer

    return guarded


def _removed(answer: object) -> bool:
    return not isinstance(answer, RowsModifiedConfirmation) or answer.rows != 0


def _new_name(request: Any) -> object:
    fields = getattr(request, "update", request)
    return getattr(fields, "name", MISSING)


def _object_writes(
    run: LiveRun, family: ObjectFamily
) -> list[tuple[str, Callable[[Any], bool], Callable[[Any, Any], None]]]:
    insert, update, delete = OBJECT_WRITES[family]

    def made(_: Any, answer: Any) -> None:
        run.objects.add((family, answer.id_))

    def gone(request: Any, answer: object) -> None:
        if _removed(answer):
            run.objects.discard((family, request.id_))

    def kept(*_: object) -> None:
        return None

    return [
        (insert, run.may_insert_object, made),
        (
            update,
            lambda request: run.may_change_object(
                family, request.id_, _new_name(request)
            ),
            kept,
        ),
        (
            delete,
            lambda request: (
                getattr(request, "logical_id", MISSING) is MISSING
                and run.may_change_object(family, request.id_)
            ),
            gone,
        ),
    ]


def _own_writes(run: LiveRun, client: VcoClient) -> dict[str, Callable[..., Any]]:
    def profile_gone(request: DeleteConfiguration, answer: object) -> None:
        if _removed(answer):
            run.profiles.discard(request.id_)

    writes: list[tuple[str, str, Callable[[Any], bool], Callable[[Any, Any], None]]] = [
        (
            "create_edge",
            "edge/edgeProvision",
            run.may_create_edge,
            lambda _, answer: run.edges.add(answer.id_),
        ),
        (
            "delete_edge",
            "edge/deleteEdge",
            run.may_delete_edge,
            lambda request, _: run.edges.discard(request.id_),
        ),
        (
            "create_enterprise_profile",
            "configuration/cloneEnterpriseTemplate",
            run.may_create_profile,
            lambda _, answer: run.profiles.add(answer.id_),
        ),
        (
            "delete_enterprise_profile",
            "configuration/deleteConfiguration",
            run.may_delete_profile,
            profile_gone,
        ),
    ]
    for family in OBJECT_WRITES:
        writes += [
            (name, f"enterprise/{_camel(name)}", admit, done)
            for name, admit, done in _object_writes(run, family)
        ]
    return {
        name: _guarded_own(getattr(client, name), method, admit, done)
        for name, method, admit, done in writes
    }


async def admit_hub(
    client: VcoClient,
    enterprise_id: int | None,
    environ: Mapping[str, str] | None = None,
) -> HubTarget:
    """Admit the role calls of the hub ``PYVELO_IT_HUB`` names, and return it.

    The test may write (``require_writes``) before anything else is checked;
    the variable unset skips the test and says what to set. The logical ID is
    looked up among the Edges and clusters of the enterprise the run
    addresses, as ``HubResolver`` finds a hub, and the run's guard then admits
    the role calls for that Edge or cluster alone (``LiveRun.check_role_call``).
    No message holds the ID.
    """
    run = run_of(client)
    require_writes(run)
    variables = os.environ if environ is None else environ
    named = variables.get(HUB_ENV, "").strip()
    if not named:
        pytest.skip(NO_HUB)
    try:
        logical_id = uuid.UUID(named)
    except ValueError:
        pytest.fail(HUB_NOT_A_LOGICAL_ID, pytrace=False)
    resolver = HubResolver(client)
    await resolver.load(ResolverContext(enterprise_id=enterprise_id))
    try:
        identity = await resolver.resolve_key(HubLogicalId(logical_id))
    except ResolutionError:
        pytest.fail(HUB_NOT_FOUND, pytrace=False)
    target_id = identity.edge_id if identity.kind == "edge" else identity.cluster_id
    check(target_id is not None, "the hub the variable names has no ID")
    assert target_id is not None
    run.hub = HubTarget(identity.kind, target_id, logical_id)
    return run.hub


def _guarded_update(
    run: LiveRun, update: Callable[..., Awaitable[AnyStoredModule | None]]
) -> Callable[..., Awaitable[AnyStoredModule | None]]:
    """*update*, the client's module update, checked before it is sent.

    ``LiveRun.check_update`` checks it.

    An update that passes may send its method (``_sends``), and ``run.seen``
    then holds the module as the Orchestrator answered, or ``_UNKNOWN``. A
    refusal of the Orchestrator carries its codes alone.
    """

    async def guarded_update(
        request: UpdateConfigurationModule, *, level: ConfigContext | None = None
    ) -> AnyStoredModule | None:
        module_id = request.configuration_module_id
        run.check_update(module_id)
        had, prior, sent = module_id in run.seen, run.seen.get(module_id), run.sent
        # From the send on, what the Orchestrator holds is not known: the write
        # may be stored whatever happens to the answer, an interrupt included.
        run.seen[module_id] = _UNKNOWN
        try:
            with _sends("configuration/updateConfigurationModule"):
                stored = await update(request, level=level)
        except BaseException as exc:
            if _stored_nothing(exc, unsent=run.sent == sent):
                if had:
                    run.seen[module_id] = prior
                else:
                    del run.seen[module_id]
            if isinstance(exc, VcoOperationError):
                raise _redacted(exc) from None
            raise
        run.seen[module_id] = (
            _UNKNOWN if stored is None else copy.deepcopy(stored.raw_data)
        )
        return stored

    return guarded_update


def _guarded_insert(
    run: LiveRun,
    insert: Callable[..., Awaitable[InsertConfigurationModuleResult | AnyStoredModule]],
) -> Callable[..., Awaitable[InsertConfigurationModuleResult | AnyStoredModule]]:
    """*insert*, the client's module insert, checked before it is sent.

    ``LiveRun.check_insert`` checks it.

    An insert that passes may send its method (``_sends``); the module it made
    is then one the run inserted (``run.inserted``, for the block open on its
    configuration and name), and ``run.seen`` holds it as the Orchestrator
    answered, or ``_UNKNOWN``. A refusal of the Orchestrator carries its codes
    alone.

    An insert that ends with no answer on what became of it
    (``_left_unanswered``: cut off on its way or on the way back, interrupted
    or cancelled mid-call, answered with an HTTP status of 500 or above, or
    with an answer that cannot be read) may be stored all the same, and
    nothing gave the ID of what it made: the run keeps the block it was sent
    in (``run.unanswered_inserts``), and the restore of that block looks for
    the module. Any other failed insert leaves no record: one that never
    began or was not transmitted, and one the Orchestrator answered with an
    error or with an HTTP status below 500.
    """

    async def guarded_insert(
        request: InsertConfigurationModule, *, level: ConfigContext | None = None
    ) -> InsertConfigurationModuleResult | AnyStoredModule:
        run.check_insert(request.configuration_id, request.name)
        sent = run.sent
        try:
            with _sends("configuration/insertConfigurationModule"):
                inserted = await insert(request, level=level)
        except BaseException as exc:
            block = run.block_for(request.configuration_id, request.name)
            if block is not None and _left_unanswered(exc, begun=run.sent != sent):
                run.unanswered_inserts.append(block)
            if isinstance(exc, VcoOperationError):
                raise _redacted(exc) from None
            raise
        block = run.block_for(request.configuration_id, request.name)
        if block is not None:
            run.inserted[inserted.id_] = block
        run.seen[inserted.id_] = (
            _UNKNOWN
            if isinstance(inserted, InsertConfigurationModuleResult)
            else copy.deepcopy(inserted.raw_data)
        )
        return inserted

    return guarded_insert


_deleting_again: ContextVar[int | None] = ContextVar(
    "live_support_deleting_again", default=None
)
"""The ID of the deleted module whose delete ``delete_again`` checked and now sends."""


def _guarded_delete(
    run: LiveRun, delete: Callable[..., Awaitable[RowsModifiedConfirmation]]
) -> Callable[..., Awaitable[RowsModifiedConfirmation]]:
    """*delete*, the client's module delete, checked before it is sent.

    ``LiveRun.check_own_delete`` checks it, or ``delete_again`` did.

    It is the one place that sends ``configuration/deleteConfigurationModule``
    (``_sends``): ``delete_module`` and ``delete_again`` call the client's
    method, and so does a pipeline's ``revert``. The run's records then say
    whether the module is deleted, or may be. A refusal of the Orchestrator
    carries its codes alone. The answer is returned as it came: its ``error``
    is the Orchestrator's text, which a test does not print.
    """

    async def send(request: DeleteConfigurationModule) -> RowsModifiedConfirmation:
        try:
            with _sends("configuration/deleteConfigurationModule"):
                return await delete(request)
        except VcoOperationError as exc:
            raise _redacted(exc) from None

    async def guarded_delete(
        request: DeleteConfigurationModule,
    ) -> RowsModifiedConfirmation:
        module_id = request.id_
        if _deleting_again.get() == module_id:
            # An answer already said this module is deleted: whatever this one
            # says, no record changes.
            return await send(request)
        block = run.check_own_delete(module_id)
        unsure, sent = run.maybe_deleted.get(module_id), run.sent
        # How each case ends. From the send on, the module may be gone whatever
        # happens to the answer, so it is in ``maybe_deleted`` first. An answer
        # that says it is deleted (no error, and a row count that is not 0)
        # leaves the records as ``delete_module`` always left them: in
        # ``deleted``, out of ``inserted`` and ``seen``. An answer that says it
        # is not (an error, or a count of 0), and any exception once the call
        # was sent, leave it in ``maybe_deleted``, ``inserted`` and ``seen``: a
        # restore that finds the module still there deletes it (one this run
        # inserted) or writes the original over it, and one that finds it gone
        # inserts the original again, or finds the layer as it was. An exception
        # with nothing sent (``run.sent`` unchanged) leaves the mark as it was.
        # The mark goes when a restore sees the module, and with its block.
        run.maybe_deleted[module_id] = block
        try:
            answer = await send(request)
        except BaseException:
            if run.sent == sent:
                _ = run.maybe_deleted.pop(module_id, None)
                if unsure is not None:
                    run.maybe_deleted[module_id] = unsure
            raise
        if not answer.error and answer.rows != 0:
            _ = run.maybe_deleted.pop(module_id, None)
            run.deleted[module_id] = block
            _ = run.inserted.pop(module_id, None)
            _ = run.seen.pop(module_id, None)
        return answer

    return guarded_delete


def _checked_pages(
    paginated: Callable[..., AsyncGenerator[PaginatedResult[Any]]],
) -> Callable[..., AsyncGenerator[PaginatedResult[Any]]]:
    """*paginated*, the client's ``portal_paginated``, with ``check_call`` before it.

    It is a generator, so the check runs when the first page is asked for.
    """

    async def guarded_paginated[T: BaseModel](
        method: str, request: PaginatedVcoModel, item_type: type[T]
    ) -> AsyncGenerator[PaginatedResult[T]]:
        check_call(method)
        async with aclosing(paginated(method, request, item_type)) as pages:
            async for page in pages:
                yield page

    return guarded_paginated


def run_of(client: VcoClient) -> LiveRun:
    """The run of *client*, made on the first call.

    That call also puts the guard on the client.

    The guard is on the client's own methods, so a test that forgets every
    helper is refused too. It covers every portal call the client makes
    (``portal``, ``portal_list`` and ``portal_paginated``): a read passes, and
    a write passes only from ``update_configuration_module``,
    ``insert_configuration_module`` or
    ``delete_configuration_module`` (inside a ``restoring`` block, to a module
    that block covers; an insert and a delete only of a firewall or a QoS
    module, where
    that block's edge is marked for deleting and inserting modules, or from
    ``delete_again`` for a module deleted in a block that is still open), or
    from a role call of the hub ``admit_hub`` admitted
    (inside a ``restoring`` block on the device settings module of a marked
    profile). A refused write carries its codes alone: the
    Orchestrator's validation text quotes the names of what it refuses, and a
    refused write in a test would put them in the test output.

    It does not cover a second client a test builds itself, nor the websocket
    calls of a client (remote diagnostics).
    """
    run = _RUNS.get(client)
    if run is not None:
        return run
    run = LiveRun()
    _RUNS[client] = run
    # Instance attributes, which shadow the methods: a spy a test puts over them
    # (``monkeypatch.setattr``) wraps these.
    attributes = vars(client)
    attributes["update_configuration_module"] = _guarded_update(
        run, client.update_configuration_module
    )
    attributes["insert_configuration_module"] = _guarded_insert(
        run, client.insert_configuration_module
    )
    attributes["delete_configuration_module"] = _guarded_delete(
        run, client.delete_configuration_module
    )
    attributes.update(_own_writes(run, client))
    attributes["portal_paginated"] = _checked_pages(client.portal_paginated)
    for name, (method, kind) in ROLE_CALLS.items():
        attributes[name] = _guarded_role_call(run, getattr(client, name), method, kind)
    for name in ("portal", "portal_list"):
        attributes[name] = _checked_call(getattr(client, name), run)
    return run


@asynccontextmanager
async def connect() -> AsyncGenerator[VcoClient]:
    """A client for the Orchestrator ``VCO_HOST`` and ``VCO_TOKEN`` name.

    It has the write guard on it.
    """
    host = os.environ.get("VCO_HOST")
    if not host:
        pytest.skip("VCO_HOST not set")
    token = os.environ.get("VCO_TOKEN")
    if not token:
        pytest.skip("VCO_TOKEN not set")
    async with VcoClient(vco_fqdn=host, token=token) as client:
        _ = run_of(client)
        yield client


async def discover_lab(client: VcoClient, enterprise_id: int | None) -> Lab:
    run = run_of(client)
    run.enterprise_id = enterprise_id
    run.access = await check_write_access(client, enterprise_id)
    profiles = await list_profiles(client, enterprise_id)
    for entry in profiles:
        if not entry.target:
            continue
        settings = find_module(
            await read_profile(client, entry.profile_id, enterprise_id),
            ConfigurationModuleName.DEVICE_SETTINGS,
        )
        if settings is not None:
            run.target_profiles[entry.profile_id] = settings.id_
    layouts = await discover_layouts(client, enterprise_id)
    run.marked_edges = {layout.edge_id for layout in layouts if layout.target}
    return Lab(
        client=client,
        enterprise_id=enterprise_id,
        layouts=layouts,
        profiles=profiles,
    )


# ---------------------------------------------------------------------------
# Sites: where a module lives, and how to read it again
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Site:
    """One module's place on the Orchestrator, with a fresh read of its layer."""

    client: VcoClient
    enterprise_id: int | None
    configuration_id: int
    name: ConfigurationModuleName
    layer: Callable[[], Awaitable[Sequence[AnyStoredModule]]]
    target: bool = False
    """Whether the owner marked the edge or profile as one the suite may write to."""
    replace_modules: bool = False
    """Whether the suite may also delete and insert modules of the edge."""
    profile: bool = False
    """Whether the module is a profile's: only a profile's device settings takes a role
    call.
    """

    async def read(self) -> AnyStoredModule | None:
        modules = await self.layer()
        return next((m for m in modules if m.name == self.name), None)

    async def read_present(self) -> AnyStoredModule:
        module = await self.read()
        check(module is not None, f"the {self.name.value} module is gone")
        assert module is not None
        return module


def edge_site(
    client: VcoClient,
    layout: EdgeLayout,
    name: ConfigurationModuleName,
    enterprise_id: int | None,
) -> Site:
    async def layer() -> Sequence[AnyStoredModule]:
        edge, _ = await read_stack(client, layout.edge_id, enterprise_id)
        return [] if edge.modules is MISSING else edge.modules

    return Site(
        client,
        enterprise_id,
        layout.configuration_id,
        name,
        layer,
        target=layout.target,
        replace_modules=layout.replace_modules,
    )


def profile_site(
    client: VcoClient,
    profile_id: int,
    name: ConfigurationModuleName,
    enterprise_id: int | None,
    *,
    target: bool = False,
) -> Site:
    async def layer() -> Sequence[AnyStoredModule]:
        profile = await read_profile(client, profile_id, enterprise_id)
        return [] if profile.modules is MISSING else profile.modules

    return Site(
        client, enterprise_id, profile_id, name, layer, target=target, profile=True
    )


RawJson = RootModel[dict[str, Any]]


async def effective_data(
    client: VcoClient,
    edge_id: int,
    name: ConfigurationModuleName,
    enterprise_id: int | None,
) -> dict[str, Any]:
    """The module's data as the Orchestrator composes it for the edge, as JSON.

    ``edge/getEdgeConfigurationModules`` merges the profile's module with the
    edge's, in the format the edge receives. Read raw, so that a key the models
    do not know is compared too. It is the one view of what an edge inherits.
    """
    request = GetEdgeConfigurationModules(edge_id=edge_id, modules=[name])
    if enterprise_id is not None:
        request.enterprise_id = enterprise_id
    try:
        result = await client.portal(
            "edge/getEdgeConfigurationModules", request, RawJson
        )
    except VcoOperationError as exc:
        raise _redacted(exc) from None
    module = expect(result.root[name.value], dict, f"the effective {name.value} module")
    return expect(module["data"], dict, f"the effective {name.value} data")


# ---------------------------------------------------------------------------
# Writing back what a test changed
# ---------------------------------------------------------------------------


def _delete_request(site: Site, module_id: int) -> DeleteConfigurationModule:
    request = DeleteConfigurationModule(id_=module_id)
    if site.enterprise_id is not None:
        request.enterprise_id = site.enterprise_id
    return request


async def delete_module(site: Site, module_id: int) -> None:
    """Delete module *module_id* of *site*; an answer with an error fails the test.

    The site is checked here (``LiveRun.check_delete``); the delete is then
    sent through the client's own method, whose guard checks the module by its
    ID and keeps the run's records (``_guarded_delete``).
    """
    run = run_of(site.client)
    run.check_delete(site.configuration_id, site.name.value, module_id)
    result = await site.client.delete_configuration_module(
        _delete_request(site, module_id)
    )
    check(not result.error, f"deleting the {site.name.value} module was refused")


async def delete_again(site: Site, module_id: int) -> RowsModifiedConfirmation:
    """Send one more delete of a module this run deleted, and return the answer.

    It is for the one test that records what the Orchestrator answers to the
    delete of a module that is gone. A block must be open on *site*, marked
    for deleting and inserting modules, and an answer to this run must have
    said that *module_id* was deleted inside that block, which is still open
    (``LiveRun.check_delete_again``): no other delete is sent this way. The
    answer's ``error`` is the
    Orchestrator's text: read whether it is there, and do not print it.
    """
    run = run_of(site.client)
    run.check_delete_again(site.configuration_id, site.name.value, module_id)
    token = _deleting_again.set(module_id)
    try:
        return await site.client.delete_configuration_module(
            _delete_request(site, module_id)
        )
    finally:
        _deleting_again.reset(token)


async def insert_module(site: Site, data: object, refs: object) -> None:
    """Insert a module (firewall or QoS only) with *data* exactly as given."""
    data = expect(data, dict, "the data to insert")
    enterprise = site.enterprise_id if site.enterprise_id is not None else MISSING
    if site.name is ConfigurationModuleName.FIREWALL:
        _ = await site.client.insert_configuration_module(
            InsertFirewallConfigurationModule(
                configuration_id=site.configuration_id,
                data=copy.deepcopy(data),
                enterprise_id=enterprise,
            )
        )
    elif site.name is ConfigurationModuleName.QOS:
        _ = await site.client.insert_configuration_module(
            InsertQosConfigurationModule(
                configuration_id=site.configuration_id,
                data=copy.deepcopy(data),
                refs=copy.deepcopy(refs) if isinstance(refs, dict) else MISSING,  # pyright: ignore[reportUnknownArgumentType]
                enterprise_id=enterprise,
            )
        )
    else:
        raise AssertionError(f"a {site.name.value} module cannot be inserted")


@dataclass(frozen=True)
class Original:
    """A module as the test found it."""

    module_id: int
    data: object
    refs: object
    """To insert the module again, and to put back the rows ``restored_refs`` keeps."""
    beside: frozenset[int] = frozenset()
    """The IDs of the other modules of the name, where the read that found this
    one listed more than one. The block deals with this one alone; the others
    are kept so that a restore does not take one of them for a module this run
    inserted (``LiveRun.take_unanswered``).
    """


SEGMENT_DRIFT_KEY = "routeMapsVersion"
"""Added by the Orchestrator to a deviceSettings segment entry, on a write."""


def _segment_key(entry: object) -> object:
    if isinstance(entry, dict):
        descriptor = cast("dict[str, object]", entry).get("segment")
        if isinstance(descriptor, dict):
            return cast("dict[str, object]", descriptor).get("segmentId")
    return None


def settle(name: ConfigurationModuleName, before: object, after: object) -> object:
    """*after*, less the keys the Orchestrator added on a write to what *before* was.

    Only ``routeMapsVersion`` on a deviceSettings segment entry that did not have
    it (or is new): accepted drift. Anything else, here or elsewhere, stays.
    """
    if (
        name is not ConfigurationModuleName.DEVICE_SETTINGS
        or not isinstance(before, dict)
        or not isinstance(after, dict)
    ):
        return after
    settled = copy.deepcopy(cast("dict[str, Any]", after))
    had = {
        _segment_key(entry): SEGMENT_DRIFT_KEY in cast("dict[str, object]", entry)
        for entry in cast("dict[str, Any]", before).get("segments") or []
        if isinstance(entry, dict)
    }
    for entry in settled.get("segments") or []:
        if isinstance(entry, dict) and not had.get(_segment_key(entry), False):
            _ = cast("dict[str, object]", entry).pop(SEGMENT_DRIFT_KEY, None)
    return settled


def changes_between(
    name: ConfigurationModuleName,
    before: object,
    after: object,
) -> tuple[Edit, ...]:
    """The exact edits from *before* to *after*, less the accepted drift."""
    root = schema_of(MODULE_ROOTS[name.value])
    settled = cast("Json", settle(name, before, after))
    return diff(root, cast("Json", before), settled, Scope(module=name.value), "exact")


def vco_own_on_insert(
    name: ConfigurationModuleName, before: object, changes: Sequence[Edit]
) -> tuple[tuple[Edit, ...], tuple[Edit, ...]]:
    scope = Scope(module=name.value)
    locator = Locator(schema_of(MODULE_ROOTS[name.value]), cast("Json", before), scope)
    own: list[Edit] = []
    rest: list[Edit] = []
    for change in changes:
        place = locator.place_at(change.path)
        owned = place is not None and (
            is_owned(place, scope)
            or (
                isinstance(change, Set)
                and not isinstance(change.before, Absent)
                and not isinstance(change.after, Absent)
                and strip_owned(place, change.before, scope)
                == strip_owned(place, change.after, scope)
            )
        )
        (own if owned else rest).append(change)
    return tuple(own), tuple(rest)


def has_key(value: object, key: str) -> bool:
    """Whether *key* is a key of *value* or of anything inside it."""
    if isinstance(value, dict):
        return any(
            k == key or has_key(v, key)
            for k, v in cast("dict[str, object]", value).items()
        )
    if isinstance(value, list):
        return any(has_key(v, key) for v in cast("list[object]", value))
    return False


OVERRIDE_KEY = "outboundOverride"
"""Not a key of the VCO or the edge: no firewall module may be sent or read with it."""


def check_no_override_flag(
    label: str, before: object, payload: object, read_back: object
) -> None:
    """No firewall payload and no read-back carries the key.

    Say whose it is if one does.

    *before* is the module as it was read before the write (None if there was
    none). A key it already had is a stray of the lab's data (an older library
    wrote it): a write drops it, so the payload and the read-back must not have
    it either way, but the message tells which case it is.
    """
    had = before is not None and has_key(before, OVERRIDE_KEY)
    origin = (
        "the module already had it before the write (it was not dropped)"
        if had
        else "the module did not have it before the write (the write added it)"
    )
    check(
        not has_key(payload, OVERRIDE_KEY),
        f"{label}: the firewall payload carries {OVERRIDE_KEY}; {origin}",
    )
    check(
        not has_key(read_back, OVERRIDE_KEY),
        f"{label}: the firewall as read back carries {OVERRIDE_KEY}; {origin}",
    )


# -- a copy of the original, outside the repository ---------------------------

BACKUP_DIR_ENV = "PYVELO_IT_BACKUP_DIR"
_backup_dir: pathlib.Path | None = None
_LEFT: dict[pathlib.Path, str] = {}
"""The backup of each module not yet put back, with the module's name."""


def _repository_root() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / ".git").exists():
            return parent
    return None


def _backups() -> pathlib.Path:
    """A private directory for backups: ``$PYVELO_IT_BACKUP_DIR`` or a new temp one.

    A backup holds lab configuration, so the directory must be outside the
    repository: one inside it is refused.
    """
    global _backup_dir  # noqa: PLW0603 (tests reset it with monkeypatch.setattr(live, "_backup_dir", None))
    if _backup_dir is None:
        root = os.environ.get(BACKUP_DIR_ENV)
        if root:
            chosen = pathlib.Path(root).resolve()
            repository = _repository_root()
            if repository is not None and chosen.is_relative_to(repository):
                raise RuntimeError(f"{BACKUP_DIR_ENV} must be outside the repository")
            _backup_dir = chosen
            _backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        else:
            _backup_dir = pathlib.Path(tempfile.mkdtemp(prefix="pyvelo-it-backups-"))

            def remove_if_empty(path: pathlib.Path = _backup_dir) -> None:
                with suppress(
                    OSError
                ):  # a backup is still there: that is the point of it
                    path.rmdir()

            _ = atexit.register(remove_if_empty)
    return _backup_dir


def _backup_refs(name: ConfigurationModuleName, refs: object) -> object:
    """The refs a restore may need.

    Only a QoS insert takes any, and none is a client connector's.

    The client-connector ref carries a login token, so it is never stored.
    """
    if name is not ConfigurationModuleName.QOS or not isinstance(refs, dict):
        return None
    return {
        key: value
        for key, value in cast("dict[str, object]", refs).items()
        if "clientConnector" not in key
    }


def save_backup(site: Site, original: Original) -> pathlib.Path:
    """Write *original* to a private file.

    Then a restore that fails is not the end of it.
    """
    path = _backups() / f"{uuid.uuid4().hex}-{site.name.value}.json"
    document = {
        "module": site.name.value,
        "configuration_id": site.configuration_id,
        "module_id": original.module_id,
        "data": original.data,
        "refs": _backup_refs(site.name, original.refs),
    }
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(document, handle)
    _LEFT[path] = site.name.value
    return path


def report_leftover_backups(write: Callable[[str], object]) -> None:
    """Say, through *write*, where the backup of each module not put back is; once.

    Only a backup whose file is still there is listed, and the list is then empty.
    """
    left = {path: name for path, name in _LEFT.items() if path.exists()}
    _LEFT.clear()
    if not left:
        return
    _ = write(
        f"live suite: {len(left)} module(s) were not put back; the original of "
        "each is saved at:"
    )
    for path, name in left.items():
        _ = write(f"  {path}  ({name})")


def _print_to_stderr(line: str) -> None:
    print(line, file=sys.stderr)  # noqa: T201  # runs at exit, after logging may have been shut down


_ = atexit.register(report_leftover_backups, _print_to_stderr)


async def capture(site: Site) -> Original | None:
    """The raw data and refs of the module now, or None if the layer lacks it.

    The module is the first of the name that the layer lists, as ``Site.read``
    gives it; the IDs of any others of the name go with it (``Original.beside``).
    """
    held = [module for module in await site.layer() if module.name == site.name]
    if not held:
        return None
    module = held[0]
    return Original(
        module_id=module.id_,
        data=copy.deepcopy(module.raw_data),
        refs=copy.deepcopy(module.raw_refs),
        beside=frozenset(other.id_ for other in held[1:]),
    )


def refs_as_read(
    module: AnyStoredModule, document: Mapping[str, Any]
) -> dict[str, Any] | MISSING:
    """The refs a write of *document* to *module* carries.

    The module's refs as read, less the append-only names.

    Only a deviceSettings or QoS module whose data has segments carries them
    and is not new, and only where the refs were read; any other write is of
    data alone. A copy, taken from *module* as it was just read.
    """
    refs = module.raw_refs
    segments = document.get("segments")
    sends = (
        not module.is_new
        and str(getattr(module, "name", "")) in ALWAYS_SEND_REFS
        and isinstance(segments, list)
        and bool(cast("list[object]", segments))
    )
    if not sends or not isinstance(refs, dict):
        return MISSING
    return {
        str(name): copy.deepcopy(rows)
        for name, rows in cast("dict[object, Any]", refs).items()
        if name not in APPEND_ONLY_REF_NAMES
    }


_ROLE_REF_WORDS = ("edgeHub", "backHaul", "Bridge", "dataCenter", "clientConnector")


def _restorable(name: object) -> bool:
    return (
        isinstance(name, str)
        and name not in APPEND_ONLY_REF_NAMES
        and not any(word in name for word in _ROLE_REF_WORDS)
    )


def _ref_rows(rows: object) -> list[dict[str, Any]]:
    held = rows if isinstance(rows, list) else [rows]
    return [
        cast("dict[str, Any]", r)
        for r in cast("list[object]", held)
        if isinstance(r, dict)
    ]


def _ref_key(row: Mapping[str, Any]) -> tuple[object, object]:
    segment = row.get("segmentLogicalId") or row.get("segmentObjectId")
    return segment, row.get("logicalId") or row.get("enterpriseObjectId")


def ref_associations(refs: object) -> dict[str, list[tuple[object, object]]]:
    """What each restorable ref names: segment and object, never row IDs or tokens."""
    if not isinstance(refs, dict):
        return {}
    found = {
        str(name): sorted((_ref_key(row) for row in _ref_rows(rows)), key=repr)
        for name, rows in cast("dict[object, object]", refs).items()
        if _restorable(name)
    }
    return {name: keys for name, keys in found.items() if keys}


def restored_refs(original: object, current: Mapping[str, Any]) -> dict[str, Any]:
    """*current* with each restorable ref set back to the rows *original* held.

    A row still there is sent as read; one gone is sent as the original had it,
    less its row ID.
    """
    out = dict(current)
    held = cast("dict[object, object]", original) if isinstance(original, dict) else {}
    for name in {*held, *current}:
        if not _restorable(name):
            continue
        now = {_ref_key(row): row for row in _ref_rows(current.get(str(name)))}
        rows = [
            copy.deepcopy(now.get(_ref_key(row)))
            or {k: copy.deepcopy(v) for k, v in row.items() if k != "id"}
            for row in _ref_rows(held.get(name))
        ]
        if not rows:
            _ = out.pop(str(name), None)
        else:
            was = held.get(name)
            out[str(name)] = rows if isinstance(was, list) or len(rows) > 1 else rows[0]
    return out


async def write_data(
    site: Site, module: AnyStoredModule, data: object, refs: object = None
) -> None:
    """Send *data* to the module as it stands (its version).

    Send it with the refs a library write of it carries (``refs_as_read``), or
    with the restorable refs of *refs* put back (``restored_refs``).
    """
    document = expect(data, dict, "the data to write")
    sent = refs_as_read(module, document)
    if refs is not None and sent is not MISSING:
        sent = restored_refs(refs, sent)
    _ = await site.client.update_configuration_module(
        UpdateConfigurationModule(
            configuration_module_id=module.id_,
            enterprise_id=(
                site.enterprise_id if site.enterprise_id is not None else MISSING
            ),
            version=module.version or MISSING,
            update=ConfigurationModuleUpdate(data=copy.deepcopy(document), refs=sent),
            return_data=True,
        ),
        level=module.config_context,
    )


async def restore(site: Site, original: Original | None, block: Block) -> None:
    """Put the module back as *original* and check that it is.

    Undo only what this run did. *block* is the open block being restored.

    The raw data goes back as written, under the module's current version. A
    module this run inserted is deleted; one it deleted is inserted again; one
    it wrote gets the original data. Where the module is not as the
    Orchestrator last answered this run (another writer changed, added or
    removed it) nothing is written and the test fails. A module inserted again
    may differ from the original only where the engine declares the value the
    Orchestrator's own (``vco_own_on_insert``); that is noted in ``LiveRun.noted``.

    One module that the run was never told of counts as its own: the module
    that an insert left which ended with no answer on what became of it
    (``_left_unanswered``: cut off, interrupted, answered with an HTTP status
    of 500 or above, or with an answer that cannot be read; not an insert the
    Orchestrator answered with an error, nor one that was not transmitted).
    Where such an insert was sent in this block, the module now there was not
    there when the block opened, it has a higher ID than every module this run
    has found, inserted or deleted by the time of this restore, and, where the
    block found a module, this run deleted that one or sent a delete of it,
    the module is taken for the one that insert stored
    (``LiveRun.take_unanswered``) and undone as a module this run inserted:
    deleted where the block found none, the original's data written over it
    where the block found one. That rests on an assumption nothing here can
    check: that no other writer inserted that module on the same marked edge
    while the block was open. Where any of those conditions fails, the module
    is left as it is and the test fails, as for any module of another writer.

    One module of the name is read, and one is undone. If two inserts that got
    no answer each left a module, the other stays as the test left it: where
    the block found none, the check that the layer is empty again fails for
    it; where the block found one, only the module read is checked, as for any
    second module of a name.
    """
    run = run_of(site.client)
    name = site.name.value
    current = await site.read()
    if current is not None:
        # It is there: a delete of it that was not answered as done did nothing.
        _ = run.maybe_deleted.pop(current.id_, None)
        # And it may be what an insert that got no answer left.
        beside = original.beside if original is not None else frozenset[int]()
        run.take_unanswered(block, current.id_, beside)
    if original is None:
        if current is None:
            return
        check(
            current.id_ in run.inserted,
            f"restore: a {name} module this run did not insert is there now; it "
            "was left as it is; check who created it, and delete it by hand if "
            "the lab should not have it",
        )
        await delete_module(site, current.id_)
        check(
            await site.read() is None,
            f"restore: the {name} module the test added is still there",
        )
        return
    if current is None:
        check(
            original.module_id in run.deleted
            or original.module_id in run.maybe_deleted,
            f"restore: the {name} module is gone and this run did not delete it; "
            "it was not put back; check who deleted it, and insert it again "
            "from the saved original if it is wanted",
        )
        await insert_module(site, original.data, original.refs)
    else:
        check(
            current.id_ == original.module_id or current.id_ in run.inserted,
            f"restore: another {name} module is there than the one the test "
            "began with, and this run did not insert it; it was left as it is; "
            "check who replaced the module, and put the original back by hand "
            "if it is wanted",
        )
        expected = run.seen.get(current.id_, _UNKNOWN)
        if expected is not _UNKNOWN:
            outside = changes_between(site.name, expected, current.raw_data)
            check(
                not outside,
                f"restore: the {name} module changed outside this run after its "
                f"last write ({describe(outside)}); it was left as it is, with "
                f"this run's changes; check who else changed the {name} module, "
                "and put the original back by hand if it is wanted",
            )
        if changes_between(site.name, original.data, current.raw_data) or (
            _refs_sent(current, original.data)
            and ref_associations(original.refs) != ref_associations(current.raw_refs)
        ):
            await write_data(site, current, original.data, original.refs)
    after = await site.read()
    check(after is not None, f"restore: the {name} module is missing")
    assert after is not None
    changes = changes_between(site.name, original.data, after.raw_data)
    if after.id_ != original.module_id:
        own, changes = vco_own_on_insert(site.name, original.data, changes)
        if own:
            line = (
                f"restore: the {name} module was inserted again; the Orchestrator's "
                f"own on an insert: {describe(own)}"
            )
            run.noted.append(line)
            _print_to_stderr(line)
    check(
        not changes,
        f"restore: the {name} module differs from the original after "
        f"writing it back: {describe(changes)}",
    )
    if _refs_sent(after, original.data):
        now, was = ref_associations(after.raw_refs), ref_associations(original.refs)
        differ = sorted(n for n in {*now, *was} if now.get(n) != was.get(n))
        check(
            not differ,
            f"restore: the refs of the {name} module differ from the original "
            f"after writing it back: {', '.join(differ)}",
        )


def _refs_sent(module: AnyStoredModule, data: object) -> bool:
    return (
        isinstance(data, dict)
        and refs_as_read(module, cast("Mapping[str, Any]", data)) is not MISSING
    )


def ref_names(refs: object) -> list[str]:
    """The names of the refs; their content (IDs, login tokens) is not stable."""
    return sorted(cast("dict[str, object]", refs)) if isinstance(refs, dict) else []


@contextmanager
def interrupts_held() -> Generator[None]:
    """For the length of the block, hold Ctrl-C; deliver it once the block is left.

    Only the main thread takes signals; in another thread nothing is held.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    noted = False

    def note(_signal: int, _frame: object) -> None:
        nonlocal noted
        if not noted:
            print(  # noqa: T201  # a signal handler tells the person who pressed Ctrl-C
                "live suite: holding Ctrl-C until the module is put back",
                file=sys.stderr,
            )
        noted = True

    previous = signal.signal(signal.SIGINT, note)
    try:
        yield
    finally:
        _ = signal.signal(
            signal.SIGINT, previous if previous is not None else signal.SIG_DFL
        )
        if noted:
            signal.raise_signal(signal.SIGINT)


def _ended_with(error: BaseException) -> str:
    """How a test's writes ended, for the failure of the restore after them to say.

    As ``failure_text`` gives the error, or in the words of a failure or a
    skip the suite worded itself; never the error's own text.
    """
    if isinstance(error, pytest.skip.Exception):
        return f"the test had skipped before that ({error})"
    return f"the test had failed before that ({failure_text(error) or error})"


@asynccontextmanager
async def restoring(site: Site) -> AsyncGenerator[Original | None]:
    """Run a test's writes to *site*'s module and, however they end, undo them.

    The block is open for the client's write guard from the backup until the
    restore is done, so that the restore's own writes are covered.

    A restore that fails is one worded failure with no exception chained to
    it: a chained exception is reported with its own text, which can quote the
    lab. It gives the restore's error as ``failure_text`` does, where the suite
    did not word it (a refused write as its class, operation and codes; by
    its class alone where ``failure_text`` gives nothing), then says how the
    test's own writes had ended, where they ended
    with an error (``_ended_with``), then where the original is saved. Only
    this block knows which exception is the test's own: the chain a report is
    made from holds the restore's errors and the causes of the test's as well.
    """
    run = run_of(site.client)
    require_writes(run)
    check(site.target, NOT_A_TARGET)
    original = await capture(site)
    backup = save_backup(site, original) if original is not None else None
    if original is not None:
        run.seen[original.module_id] = copy.deepcopy(original.data)
    entry: Block = (site, original.module_id if original is not None else None)
    run.open.append(entry)
    ended: BaseException | None = None
    try:
        try:
            yield original
        except BaseException as error:
            ended = error
            raise
        finally:
            with interrupts_held():
                try:
                    await restore(site, original, entry)
                except (Exception, pytest.fail.Exception) as exc:
                    if backup is None and ended is None:
                        raise
                    said = [
                        str(exc)
                        if isinstance(exc, (pytest.fail.Exception, LiveSuiteError))
                        else failure_text(exc) or type(exc).__name__
                    ]
                    if ended is not None:
                        said.append(_ended_with(ended))
                    if backup is not None:
                        said.append(
                            f"the original {site.name.value} module is saved at "
                            f"{backup}"
                        )
                    raise pytest.fail.Exception(
                        "; ".join(said), pytrace=False
                    ) from None
                else:
                    if backup is not None:
                        backup.unlink(missing_ok=True)
                        _ = _LEFT.pop(backup, None)
    finally:
        run.close(entry)


async def own_data_refusal(site: Site) -> str | None:
    """Why the Orchestrator does not take the module's own data back.

    ``None`` where it does.

    Some modules of a lab are not valid as they stand (an address missing from a
    LAN network, say) and every write to them is refused, whatever it holds: the
    answer is then the codes of the refusal. A module that is not there is
    answered too. Any other error of the write, the client's own included, is
    raised: it says nothing of the module.

    The write is not free: the Orchestrator may add ``routeMapsVersion`` to a
    deviceSettings segment entry of a module it takes (``settle``). That key is
    accepted drift: it stays, and ``restore`` does not count it.
    """
    async with restoring(site) as original:
        module = await site.read()
        if original is None or module is None:
            return "the module is not there"
        try:
            await write_data(site, module, original.data)
        except DataRefusedError as refusal:
            return refusal.error
    return None


async def accepts_a_write(site: Site) -> bool:
    """Whether the Orchestrator takes the module's own data back.

    As ``own_data_refusal`` says.
    """
    return await own_data_refusal(site) is None


# ---------------------------------------------------------------------------
# What a test reports of a write
# ---------------------------------------------------------------------------


def record(capsys: pytest.CaptureFixture[str], line: str) -> None:
    """Print *line* on a line of its own, past the capture.

    So a passing test shows it.
    """
    with capsys.disabled():
        print(f"\n{line}")  # noqa: T201  # record prints past the capture, so a passing test shows the line


# ---------------------------------------------------------------------------
# What the Orchestrator answered the client
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Answer:
    """One answer of the Orchestrator, as the client received it.

    The body is lab data. It stays in memory: a test reads it through
    ``answer_form`` and never prints it, and the repr of an answer leaves it out.
    """

    method: str
    status: int
    body: bytes = field(repr=False)


def _method_of(content: str | None) -> str:
    """The JSON-RPC method of a request body, or ``""`` where it cannot be read."""
    try:
        request = cast("object", json.loads(content or ""))
    except ValueError:
        return ""
    if not isinstance(request, dict):
        return ""
    method = cast("dict[str, object]", request).get("method")
    return method if isinstance(method, str) else ""


def record_answers(client: VcoClient, monkeypatch: pytest.MonkeyPatch) -> list[Answer]:
    """Record, in the list returned, every answer *client* receives from now on.

    It wraps the request the client sends over HTTP, which is behind the write
    guard of ``run_of``: a write the guard refuses is never sent, so never
    recorded. The test's ``monkeypatch`` puts the client back at its end.
    """
    answers: list[Answer] = []
    send = client._send_request  # pyright: ignore[reportPrivateUsage]

    async def recording(
        http_method: str,
        url: str,
        *,
        params: dict[str, object] | None = None,
        json_data: dict[str, object] | None = None,
        content: str | None = None,
    ) -> httpx2.Response:
        response = await send(
            http_method, url, params=params, json_data=json_data, content=content
        )
        answers.append(
            Answer(_method_of(content), response.status_code, response.content)
        )
        return response

    monkeypatch.setattr(client, "_send_request", recording)
    return answers


def answer_form(answer: Answer) -> str:
    """How *answer* answers a module update, with its HTTP status.

    Nothing of its body.

    The body holds names and IDs of the lab, so only its form is said: a
    refusal by the precondition error, another error, the module row, or a
    row count (the count is a number and nothing else is read from it).
    """
    status = f"HTTP {answer.status}"
    text = answer.body.decode(errors="replace")
    if is_precondition_answer(text):
        return f"refused with the precondition error ({status})"
    try:
        document = cast("object", json.loads(text))
    except ValueError:
        return f"an answer that is not JSON ({status})"
    if isinstance(document, dict):
        fields = cast("dict[str, object]", document)
        if isinstance(fields.get("error"), dict):
            return f"refused with another error ({status})"
        result = fields.get("result")
        if isinstance(result, dict):
            row = cast("dict[str, object]", result)
            if "data" in row:
                return f"not refused: the module row ({status})"
            rows = row.get("rows")
            if isinstance(rows, int) and not isinstance(rows, bool):
                return f"not refused: a row count of {rows} ({status})"
    return f"an answer of another shape ({status})"


def without_return_data(client: VcoClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Send *client*'s module updates and inserts without ``returnData``.

    An Orchestrator then answers with a row count, as one that ignores
    ``returnData`` does. The wrappers are over the client's methods as they are
    now, the guard of ``run_of`` among them, so the guard still refuses and
    counts every write before anything is sent. The request passed in is
    changed.
    """
    update = client.update_configuration_module
    insert = client.insert_configuration_module

    async def update_without(
        request: UpdateConfigurationModule, *, level: ConfigContext | None = None
    ) -> AnyStoredModule | None:
        request.return_data = MISSING
        return await update(request, level=level)

    async def insert_without(
        request: InsertConfigurationModule, *, level: ConfigContext | None = None
    ) -> InsertConfigurationModuleResult | AnyStoredModule:
        request.return_data = MISSING
        return await insert(request, level=level)

    monkeypatch.setattr(client, "update_configuration_module", update_without)
    monkeypatch.setattr(client, "insert_configuration_module", insert_without)


def losing_the_insert_answer(
    client: VcoClient, monkeypatch: pytest.MonkeyPatch, *, sent: bool
) -> list[int]:
    """Have the next module insert of *client* end as one whose answer is lost.

    The caller gets ``httpx2.ReadTimeout``, as from a request whose answer did
    not arrive: the client passes a transport error on as it is, and a save
    then keeps the module new and its name in ``state.unconfirmed_inserts``.

    With *sent*, the insert is sent first, through the client's method as it
    is now, the guard of ``run_of`` included: the guard checks it and records
    the module as one this run inserted, and its ID is appended to the list
    returned. Without *sent*, nothing is sent: the request never left.

    Only the next insert is lost. Every later one goes through as it would
    without this, so that the insert a ``restoring`` block puts a deleted
    module back with is sent and answered. The test's ``monkeypatch`` takes
    the wrapper off at its end; pass the patch of a ``monkeypatch.context()``
    block to take it off sooner.
    """
    inserted: list[int] = []
    insert = client.insert_configuration_module
    lost = False

    async def losing(
        request: InsertConfigurationModule, *, level: ConfigContext | None = None
    ) -> InsertConfigurationModuleResult | AnyStoredModule:
        nonlocal lost
        if lost:
            return await insert(request, level=level)
        lost = True
        if sent:
            stored = await insert(request, level=level)
            inserted.append(stored.id_)
        raise httpx2.ReadTimeout("the answer to the insert was lost")

    monkeypatch.setattr(client, "insert_configuration_module", losing)
    return inserted


def read_backs(answers: Sequence[Answer]) -> int:
    """How many of *answers* are to ``getConfiguration``.

    That is the request ``write_module`` reads a module back with.

    An edge site and an edge load of the pipeline read the configuration stack
    and are not counted. Whichever method of the client sent the request, it
    counts.
    """
    return sum(answer.method == "configuration/getConfiguration" for answer in answers)


# ---------------------------------------------------------------------------
# What a failed test reports
# ---------------------------------------------------------------------------


def failure_text(error: BaseException) -> str | None:  # noqa: PLR0911 (existing: split it when it next changes)
    """*error* as what holds no lab data, or ``None`` where the report is left as it is.

    It keeps the class, error codes and types, redacted paths and the
    ``outcome`` of a write, and nothing else of the error: not its message or
    arguments, not the notes a save adds, not the text of an error it was raised
    from, any of which can quote names and values of the lab.
    """
    kind = type(error).__name__
    if isinstance(error, (pytest.fail.Exception, pytest.skip.Exception)):
        return None
    if isinstance(error, LiveSuiteError):
        return str(error)
    if isinstance(error, ConfigConflictError):
        return f"{kind} ({error.detail})"
    if isinstance(error, VcoOperationError):
        return f"{kind} in {error.operation}: {refusal_codes(error)}"
    if isinstance(error, VcoHttpError):
        return f"{kind}: HTTP {error.status_code}"
    if isinstance(error, ValidationError):
        types = sorted({str(entry["type"]) for entry in error.errors()})
        return (
            f"{kind} for {error.title}: {error.error_count()} error(s) "
            f"of type {', '.join(types)}"
        )
    entries = getattr(error, "errors", None)
    if isinstance(entries, list):
        listed = cast("list[object]", entries)
        codes = sorted(
            {
                code
                for entry in listed
                if isinstance(code := getattr(entry, "code", None), str)
            }
        )
        return (
            f"{kind}: {len(listed)} error(s) with code {', '.join(codes) or 'unknown'}"
        )
    return kind


def redact_report(
    item: pytest.Item, call: pytest.CallInfo[None], report: pytest.TestReport
) -> None:
    """Replace the report of a failed live configuration test by ``failure_text``.

    And by the line that raised.

    A test is a live configuration test if it is marked ``integration`` and
    uses the ``lab`` fixture; the frames tests assert on values and are left
    alone. The place is the last frame in the tests' own code: a frame of this
    support module, or of a library the test called, is not where the test went
    wrong. Where no frame is in a ``tests`` directory it is the last frame.
    """
    if not report.failed or call.excinfo is None:
        return
    if item.get_closest_marker("integration") is None:
        return
    # Only a test function has fixtures; ``Item`` is the signature the hook has.
    if "lab" not in cast("list[str]", getattr(item, "fixturenames", [])):
        return
    text = failure_text(call.excinfo.value)
    if text is None:
        return
    entries = list(call.excinfo.traceback)
    paths = [pathlib.Path(str(entry.path)) for entry in entries]
    in_tests = [i for i, path in enumerate(paths) if "tests" in path.parts]
    own = [i for i in in_tests if "support" not in paths[i].parts]
    at = (own or in_tests or [len(entries) - 1])[-1]
    report.longrepr = f"{text} (raised at {paths[at].name}:{entries[at].lineno + 1})"
