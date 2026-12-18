from typing import final

import pytest
from pyvelo.core.identity import EdgeId, EdgeIdentity, LinkId, LinkIdentity
from pyvelo.frames import reader as reader_module
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import FrameMeta


@final
class IdsStub:
    def __init__(self, *identities: EdgeIdentity | LinkIdentity) -> None:
        self.by_key: dict[object, object] = {
            (EdgeId if isinstance(i, EdgeIdentity) else LinkId)(i.id): i
            for i in identities
        }

    def find(self, key: object) -> object:
        return self.by_key.get(key)


def fake_ids(
    monkeypatch: pytest.MonkeyPatch, *identities: EdgeIdentity | LinkIdentity
) -> None:
    async def load_ids(_client: object, _enterprise_id: int | None) -> IdsStub:
        return IdsStub(*identities)

    monkeypatch.setattr(reader_module, "load_ids", load_ids)


def meta_of(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return FrameMeta.model_validate_json(frame.meta.model_dump_json())


def assert_same_schema(full: Frame, empty: Frame) -> None:
    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema
