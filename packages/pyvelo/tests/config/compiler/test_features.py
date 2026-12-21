import ast
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest
from compiler_examples import GROUP, NEW, create_group, load_reading
from compiler_graphs import EMPTY
from compiler_readings import CONTRACT
from pydantic import create_model
from pyvelo.config.compiler import registry
from pyvelo.config.compiler.actions import Condition, Limits, Operation, Witness
from pyvelo.config.compiler.claims import Equals, expand
from pyvelo.config.compiler.features.inputs import Group, GroupPart
from pyvelo.config.compiler.graph import Composition, Observations
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import Facet, Field, Layer, Slot
from pyvelo.config.compiler.read_contract import InventoryRow
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.registry import FEATURES, Registry
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.source import parse_source
from pyvelo.config.compiler.values import Known


def test_each_semantic_slot_has_one_interpreter() -> None:
    features = tuple(FEATURES)
    with pytest.raises(ValueError, match="ownership"):
        Registry((*features, features[0]))


def test_a_publication_without_a_verifier_cannot_be_registered() -> None:
    group = next(f for f in FEATURES if f.kind == "AddressGroup")
    broken = replace(group.producers[0], verify=None)
    with pytest.raises(ValueError, match="verifier"):
        Registry((replace(group, producers=(broken,)),))


def test_only_composition_imports_concrete_features() -> None:
    root = Path(registry.__file__).parent
    imports = {
        (p.name, node.module)
        for p in root.glob("*.py")
        if p.name != "registry.py"
        for node in ast.walk(ast.parse(p.read_text()))
        if isinstance(node, ast.ImportFrom)
        and node.module
        and node.module.startswith("pyvelo.config.compiler.features")
    }
    assert not imports
    for file in (root / "publish").rglob("*.py"):
        if file.stem in {"groups", "firewall", "associations"}:
            continue
        tree = ast.parse(file.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith(
                    "pyvelo.config.compiler.features"
                )
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert node.value not in FEATURES.producers


async def test_an_added_setting_flows_from_input_to_verified_save(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = FEATURES.by_kind["AddressGroup"]
    groups, *others = original.read.inventory

    class TaggedGroup(Group):
        tag: str = ""

    header = create_model("TaggedPart", __base__=GroupPart, spec=(TaggedGroup, ...))
    stored = Slot(GROUP, Layer.ENTERPRISE, (Field("tag"),), Facet.VALUE)

    def read(obs: Observations, row: InventoryRow) -> None:
        assert groups.read is not None
        groups.read(obs, row)
        obs.record(
            replace(stored, owner=row.owner),
            Known("old"),
            obs.witness(row.coverage, row.number, ("tag",)),
        )

    def project(ctx: Composition) -> None:
        if stored in ctx.graph.facts:
            ctx.derive(
                replace(stored, owner=ctx.edge, layer=Layer.EFFECTIVE),
                ctx.graph.facts[stored],
                "local",
                (stored,),
            )

    extension = replace(
        original,
        model=header,
        read=replace(
            original.read,
            inventory=(replace(groups, read=read), *others),
            project=project,
        ),
    )
    configured = Registry(tuple(extension if f is original else f for f in FEATURES))
    monkeypatch.setattr(registry, "FEATURES", configured)
    (doc,) = parse_source(
        PurePosixPath("setting.yaml"),
        f"""version: 2
kind: AddressGroup
key: {GROUP.key.alias}
spec: {{tag: changed}}
""",
    )
    claims = expand(registry.parse_part(doc))
    assert len(claims) == 1
    reading = await load_reading()
    changes = reconcile(replace(EMPTY, claims=claims), reading.graph, reading.base)
    assert changes.before.facts[stored] == Known("old")
    assert changes.target.facts[stored] == Known("changed")
    assert all(
        changes.target.facts[replace(stored, owner=edge, layer=Layer.EFFECTIVE)]
        == Known("changed")
        for edge in reading.edges
    )
    caps = replace(CONTRACT, variants=frozenset({"edit_group"}))
    problem = ground(changes, reading.graph, caps)
    (edit,) = problem.candidates
    assert Condition(stored, Equals("changed")) in edit.verification
    result = solve(problem, Limits())
    assert isinstance(result, Witness)
    assert result.publications == 1


def test_only_declared_publications_can_be_registered() -> None:
    group = FEATURES.by_kind["AddressGroup"]
    unsupported = replace(group.producers[0], variant="wait")
    with pytest.raises(ValueError, match="Unsupported publication"):
        Registry((replace(group, producers=(unsupported,)),))


@pytest.mark.parametrize(
    "different", [Operation("edit_group", NEW), Operation("allocate_group", GROUP)]
)
async def test_verified_publication_must_match_the_requested_operation(
    different: Operation,
) -> None:
    reading = await load_reading()
    changes = reconcile(create_group(), reading.graph, reading.base)
    _, producer = FEATURES.producers["allocate_group"]
    requested = Operation("allocate_group", NEW)
    valid = producer.candidate(changes, requested)
    assert valid is not None
    wrong = replace(valid, operation=different)
    redirected = replace(producer, build=lambda _changes, _operation: wrong)
    assert redirected.candidate(changes, requested) is None


def test_inventory_population_and_kind_have_one_reader() -> None:
    edge = FEATURES.by_kind["Edge"]
    original = next(item for item in registry.SHARED.inventory if item.kind == "Edge")
    for duplicate in (
        replace(original, read=None),
        replace(original, kind=None),
        replace(original, population="services"),
        FEATURES.by_kind["AddressGroup"].read.inventory[0],
    ):
        read = replace(edge.read, inventory=(duplicate,))
        with pytest.raises(ValueError, match="Duplicate inventory"):
            Registry(tuple(replace(f, read=read) if f is edge else f for f in FEATURES))


def test_two_resource_declarations_cannot_own_the_same_local_loss() -> None:
    profile = FEATURES.by_kind["Profile"]
    edge = FEATURES.by_kind["Edge"]
    assert edge.loss is not None
    for duplicate in (edge.loss, replace(edge.loss, fields=frozenset({Field("pool")}))):
        with pytest.raises(ValueError, match="loss ownership"):
            Registry((replace(profile, loss=duplicate), edge))
