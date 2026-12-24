"""An editor's view of Python code: what basedpyright's language server shows."""

import itertools
import json
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from threading import Timer
from types import TracebackType
from typing import Final, Self, final

from pydantic import BaseModel
from pyvelo.core.json import Json

_SERVER: Final = Path(sys.executable).with_name("basedpyright-langserver")
_CURSOR: Final = "|"
_PATIENCE: Final = 60.0


class _Item(BaseModel):
    label: str


class _Completions(BaseModel):
    items: list[_Item]


class _Markup(BaseModel):
    value: str


class _Hover(BaseModel):
    contents: _Markup


class _Parameter(BaseModel):
    label: str


class _Signature(BaseModel):
    label: str
    documentation: _Markup | None = None
    parameters: list[_Parameter]


class _Signatures(BaseModel):
    signatures: list[_Signature]


class _Diagnostic(BaseModel):
    message: str


class _Report(BaseModel):
    items: list[_Diagnostic]


class _Asked(BaseModel):
    items: list[Json]


class _Message(BaseModel):
    id: int | str | None = None
    method: str | None = None
    params: Json = None
    result: Json = None
    error: Json = None


@final
class Editor:
    """A language server on *folder*, asked about code that starts with *head*."""

    def __init__(self, folder: Path, head: str) -> None:
        self._folder = folder
        self._head = head
        self._ids = itertools.count(1)
        self._server = subprocess.Popen(  # noqa: S603 (the type checker's own server)
            [_SERVER, "--stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        config = {"typeCheckingMode": "strict", "pythonVersion": "3.13"}
        _ = (folder / "pyrightconfig.json").write_text(json.dumps(config))

    def __enter__(self) -> Self:
        root = self._folder.as_uri()
        plain: Json = ["plaintext"]
        _ = self._ask(
            "initialize",
            {
                "processId": None,
                "rootUri": root,
                "workspaceFolders": [{"uri": root, "name": "editor"}],
                "capabilities": {
                    "workspace": {"configuration": True},
                    "textDocument": {
                        "completion": {
                            "completionItem": {"documentationFormat": plain}
                        },
                        "hover": {"contentFormat": plain},
                        "diagnostic": {},
                    },
                },
            },
        )
        self._send({"method": "initialized", "params": {}})
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self._server.kill()
        _ = self._server.communicate()

    def _send(self, message: Mapping[str, Json]) -> None:
        body = json.dumps({"jsonrpc": "2.0", **message}).encode()
        assert self._server.stdin is not None
        _ = self._server.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self._server.stdin.flush()

    def _receive(self) -> _Message:
        assert self._server.stdout is not None
        length = 0
        while line := self._server.stdout.readline().strip():
            name, _, value = line.partition(b":")
            if name.lower() == b"content-length":
                length = int(value)
        assert length, (
            f"the language server stopped, or gave no answer in {_PATIENCE} s"
        )
        return _Message.model_validate_json(self._server.stdout.read(length))

    def _ask(self, method: str, params: Mapping[str, Json]) -> Json:
        asked = next(self._ids)
        deadline = Timer(_PATIENCE, self._server.kill)
        deadline.start()
        try:
            self._send({"id": asked, "method": method, "params": dict(params)})
            return self._answer_to(asked)
        finally:
            deadline.cancel()

    def _answer_to(self, asked: int) -> Json:
        while True:
            message = self._receive()
            if message.method is None and message.id == asked:
                assert message.error is None, message.error
                return message.result
            if message.method is not None and message.id is not None:
                self._send({"id": message.id, "result": self._answer(message)})

    @staticmethod
    def _answer(message: _Message) -> Json:
        if message.method != "workspace/configuration":
            return None
        python: Json = {"pythonPath": sys.executable}
        return [python for _ in _Asked.model_validate(message.params).items]

    def _open(self, code: str) -> dict[str, Json]:
        uri = (self._folder / f"code{next(self._ids)}.py").as_uri()
        document: Json = {
            "uri": uri,
            "languageId": "python",
            "version": 1,
            "text": code,
        }
        self._send(
            {"method": "textDocument/didOpen", "params": {"textDocument": document}}
        )
        return {"uri": uri}

    def _at_cursor(self, request: str, line: str) -> Json:
        before, _, after = line.partition(_CURSOR)
        text = f"{self._head}{before}"
        document = self._open(f"{text}{after}\n")
        position: Json = {
            "line": text.count("\n"),
            "character": len(text) - text.rfind("\n") - 1,
        }
        return self._ask(
            f"textDocument/{request}", {"textDocument": document, "position": position}
        )

    def offered(self, line: str) -> list[str]:
        """What is offered at the `|` in *line*, without what every object has."""
        found = self._at_cursor("completion", line)
        if found is None:
            return []
        labels = [i.label for i in _Completions.model_validate(found).items]
        return [n for n in labels if not (n.startswith("__") and n.endswith("__"))]

    def hover(self, line: str) -> str:
        """The text shown for the name at the `|` in *line*."""
        found = self._at_cursor("hover", line)
        assert found is not None, f"nothing is shown at {line}"
        return _Hover.model_validate(found).contents.value

    def signature(self, line: str) -> tuple[list[str], str]:
        """The parameters and the text shown inside the call at the `|` in *line*."""
        found = self._at_cursor("signatureHelp", line)
        (signature,) = _Signatures.model_validate(found).signatures
        text = signature.documentation.value if signature.documentation else ""
        return [p.label for p in signature.parameters], text

    def problems(self, code: str) -> list[str]:
        """What is marked as wrong in *code*."""
        document = self._open(f"{self._head}{code}\n")
        found = self._ask("textDocument/diagnostic", {"textDocument": document})
        return [d.message for d in _Report.model_validate(found).items]
