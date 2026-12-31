import re
import tempfile
from io import StringIO
from pathlib import Path, PurePosixPath

import pytest
from config_strategies import MAYBE_BGP, address_groups, edges, profiles
from hypothesis import given, reject, settings
from hypothesis import strategies as st
from pydantic import BaseModel, ValidationError
from pyvelo.core.json import (
    ABSENT,
    Json,
    JsonPath,
    Value,
    is_dict,
    map_nodes,
    same_json,
)
from pyvelo.manage.flatten import FieldPath, flatten, starts_with, under
from pyvelo.manage.model import AddressGroup, Edge, Profile
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge import EdgeSegment
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.model_path import PathStep, model_steps
from pyvelo.manage.ownership import Ordered
from pyvelo.manage.yaml import load_yaml
from pyvelo.manage.yaml_comments import stored_key
from pyvelo.manage.yaml_nodes import node
from pyvelo.manage.yaml_write import WriteRefused, edited_text
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from yaml_files import write_yaml

_COMMENT = re.compile(r"# ([ef]\d+)$", re.MULTILINE)
_QUOTED_NUMBER_KEY = re.compile(r"(?<![^\s{])'(0|[1-9]\d*)'(?=:\s)")
_NUMBER_NAMES: st.SearchStrategy[str] = st.sampled_from(("0", "2", "10", "100"))
_FILE = "doc.yaml"


def _target(
    model: type[BaseModel],
    path: FieldPath,
    old: dict[FieldPath, Json],
    new: dict[FieldPath, Json],
) -> FieldPath:
    for size in range(1, len(path)):
        prefix = path[:size]
        ordered = isinstance(model_steps(model, prefix)[-1].shape, Ordered)
        if ordered and under(new, [prefix]):
            continue
        if not under(old, [prefix]) or not under(new, [prefix]):
            return prefix
    return path


def _subtree(dump: Json, path: FieldPath) -> Json:
    for segment in path:
        assert is_dict(dump)
        dump = dump[segment]
    return dump


def _stated(_: JsonPath, value: Json) -> Json:
    if not is_dict(value):
        return value
    return {k: v for k, v in value.items() if v is not None}


def _edits(
    model: type[BaseModel], before: BaseModel, after: BaseModel
) -> dict[FieldPath, Value]:
    old, new = dict(flatten(before).leaves), dict(flatten(after).leaves)
    dump: Json = after.model_dump(mode="json", exclude_none=True)
    differing = [
        p
        for p in old.keys() | new.keys()
        if not same_json(old.get(p, ABSENT), new.get(p, ABSENT))
    ]
    targets = {_target(model, p, old, new) for p in differing}

    def covered(path: FieldPath) -> bool:
        return any(
            starts_with(path, t)
            and t != path
            and not (
                isinstance(model_steps(model, t)[-1].shape, Ordered)
                and under(new, [t])
                and len(path) == len(t) + 1
            )
            for t in targets
        )

    return {
        t: ABSENT
        if not under(new, [t])
        else map_nodes(new[t], _stated)
        if t in new
        else _subtree(dump, t)
        for t in targets
        if not covered(t)
    }


def _last_line(value: object, line: int) -> int:
    if isinstance(value, CommentedMap):
        return max(
            [line]
            + [
                max(value.lc.key(k)[0], _last_line(v, value.lc.value(k)[0]))
                for k, v in value.items()
            ]
        )
    if isinstance(value, CommentedSeq):
        return max(
            [line] + [_last_line(v, value.lc.item(i)[0]) for i, v in enumerate(value)]
        )
    return line


def _span(root: CommentedMap, steps: tuple[PathStep, ...]) -> range | None:
    container: object = root
    span: range | None = None
    for at, step in enumerate(steps):
        if isinstance(container, CommentedMap):
            key = stored_key(container, step.segment)
            if key is None:
                return None
            value = container[key]
            start = container.lc.key(key)[0]
            end = _last_line(value, container.lc.value(key)[0])
        elif isinstance(container, CommentedSeq):
            shape = steps[at - 1].shape
            keys = [
                str(v[shape.key]) if isinstance(shape, Ordered) else str(v)
                for v in container
            ]
            if step.segment not in keys:
                return None
            index = keys.index(step.segment)
            value = container[index]
            start = container.lc.item(index)[0]
            end = _last_line(value, start)
        else:
            return None
        span, container = range(start, end + 1), value
    return span


def _plain_lines(document: BaseModel, *, flow: bool) -> list[str]:
    yaml = YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.width = 4096
    dump: Json = document.model_dump(mode="json", exclude_defaults=True)
    stream = StringIO()
    yaml.dump(node(dump, type(document)) if flow else dump, stream)
    return stream.getvalue().splitlines()


def _commented(lines: list[str], eol: list[bool], full: list[bool]) -> str:
    out: list[str] = []
    for at, line in enumerate(lines):
        if full[at]:
            indent = len(line) - len(line.lstrip(" -"))
            out.append(" " * indent + f"# f{at}")
        out.append(f"{line}  # e{at}" if eol[at] else line)
    return "\n".join(out) + "\n"


def _some_keys_as_numbers(text: str, data: st.DataObject) -> str:
    return _QUOTED_NUMBER_KEY.sub(
        lambda key: key[1] if data.draw(st.booleans()) else key[0], text
    )


def _check(
    model: type[BaseModel], before: BaseModel, after: BaseModel, data: st.DataObject
) -> None:
    lines = _plain_lines(before, flow=data.draw(st.booleans()))
    flags = st.lists(st.booleans(), min_size=len(lines), max_size=len(lines))
    text = _some_keys_as_numbers(
        _commented(lines, data.draw(flags), data.draw(flags)), data
    )
    changes = _edits(model, before, after)
    order = data.draw(st.permutations(sorted(changes)))
    edits = {path: changes[path] for path in order}
    loader = YAML()
    root = loader.load(text)
    assert isinstance(root, CommentedMap)
    spans = [s for p in edits if (s := _span(root, model_steps(model, p)))]
    comments = {
        match[1]: at
        for at, line in enumerate(text.splitlines())
        if (match := _COMMENT.search(line))
    }
    kept = {c for c, at in comments.items() if not any(at in s for s in spans)}
    dropped = set(comments) - set(_COMMENT.findall(edited_text(text, model, {})))
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, _FILE)
        file.write_text(text, encoding="utf-8")
        if dropped:
            with pytest.raises(WriteRefused, match="drop a comment line"):
                write_yaml(file, model, edits)
        else:
            write_yaml(file, model, edits)
        result = file.read_text(encoding="utf-8")
        assert [p.name for p in Path(folder).iterdir()] == [_FILE]
    if dropped:
        assert result == text
        return
    reloaded = model.model_validate(
        load_yaml(result, PurePosixPath(_FILE), text_keys=True)
    )
    assert flatten(reloaded).leaves == flatten(after).leaves
    found = [m[1] for line in result.splitlines() if (m := _COMMENT.search(line))]
    assert len(found) == len(set(found))
    assert kept <= set(found)


@st.composite
def _profile_pairs(draw: st.DrawFn) -> tuple[Profile, Profile]:
    drawn = draw(profiles(name="p"))
    other = draw(profiles(name="p")).model_dump(mode="json")
    contents = st.sampled_from(
        (drawn.segments[GLOBAL_SEGMENT].model_dump(mode="json"), {})
    )
    numbered = st.dictionaries(_NUMBER_NAMES, contents, max_size=2)
    dump = drawn.model_dump(mode="json")
    dump["segments"].update(draw(numbered))
    before = Profile.model_validate(dump)
    dump["segments"] = {GLOBAL_SEGMENT: dump["segments"][GLOBAL_SEGMENT]}
    dump["segments"].update(draw(numbered))
    fields = draw(st.sets(st.sampled_from(tuple(Segment.model_fields))))
    segment = dump["segments"][GLOBAL_SEGMENT]
    segment.update({f: other["segments"][GLOBAL_SEGMENT][f] for f in fields})
    if draw(st.booleans()):
        dump.update(vlans=other["vlans"], models=other["models"])
    try:
        return before, Profile.model_validate(dump)
    except ValidationError:
        reject()


@settings(deadline=None)
@given(_profile_pairs(), st.data())
def test_profile_edits_read_back_as_intended_and_keep_other_comments(
    pair: tuple[Profile, Profile], data: st.DataObject
) -> None:
    _check(Profile, *pair, data)


@st.composite
def _numbered_edges(draw: st.DrawFn, profile: Profile) -> Edge:
    edge = draw(edges(profile, name="e1"))
    segment = st.builds(EdgeSegment, bgp=MAYBE_BGP)
    numbered = draw(st.dictionaries(_NUMBER_NAMES, segment, max_size=2))
    return edge.model_copy(update={"segments": {**edge.segments, **numbered}})


@settings(deadline=None)
@given(profiles(name="p"), st.data())
def test_edge_edits_read_back_as_intended_and_keep_other_comments(
    profile: Profile, data: st.DataObject
) -> None:
    before = data.draw(_numbered_edges(profile))
    after = data.draw(_numbered_edges(profile))
    _check(Edge, before, after, data)


@settings(deadline=None)
@given(address_groups(name="g1"), address_groups(name="g1"), st.data())
def test_set_member_edits_read_back_as_intended_and_keep_other_comments(
    before: AddressGroup, after: AddressGroup, data: st.DataObject
) -> None:
    _check(AddressGroup, before, after, data)
