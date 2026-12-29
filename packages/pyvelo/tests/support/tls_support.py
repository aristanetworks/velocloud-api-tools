import asyncio
import ssl
import subprocess
import sys
import tempfile
from collections.abc import AsyncGenerator, Callable, Generator, Sequence
from contextlib import asynccontextmanager, contextmanager, suppress
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socket import socket
from socketserver import ThreadingTCPServer
from threading import Thread
from typing import Final, NamedTuple, final, override

import httpx2

type Answer = Callable[[httpx2.Request], httpx2.Response]

LIMIT: Final = 10.0


class CertificateFiles(NamedTuple):
    certificate: Path
    key: Path

    @property
    def pem(self) -> str:
        return self.certificate.read_text(encoding="ascii")


class Certificates(NamedTuple):
    self_signed: CertificateFiles
    another: CertificateFiles
    expired: CertificateFiles
    authority: CertificateFiles
    from_authority: CertificateFiles


class LostAnswerError(Exception):
    pass


def openssl(*words: str | Path) -> str:
    done = subprocess.run(  # noqa: S603  # invented certificates for these tests
        ["openssl", *words],  # noqa: S607  # each system keeps it elsewhere
        check=True,
        capture_output=True,
        text=True,
        timeout=LIMIT,
    )
    return done.stdout


def made_certificate(
    tmp_path: Path,
    *,
    days: int,
    issuer: CertificateFiles | None = None,
    extensions: Sequence[str] = (),
) -> CertificateFiles:
    folder = Path(tempfile.mkdtemp(dir=tmp_path))
    made = CertificateFiles(folder / "certificate.pem", folder / "key.pem")
    request, listed = folder / "request.pem", folder / "extensions"
    curve = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1")
    named = ("-subj", f"/CN={folder.name}", "-out", request)
    openssl("req", "-new", *curve, "-nodes", "-keyout", made.key, *named)
    lines = [
        "subjectAltName=IP:127.0.0.1",
        "subjectKeyIdentifier=hash",
        "authorityKeyIdentifier=keyid",
        *extensions,
    ]
    if issuer is None:
        lines += [
            "basicConstraints=critical,CA:TRUE",
            "keyUsage=critical,keyCertSign,digitalSignature",
        ]
        signer = ("-signkey", made.key)
    else:
        lines.append("basicConstraints=critical,CA:FALSE")
        signer = ("-CA", issuer.certificate, "-CAkey", issuer.key, "-CAcreateserial")
    listed.write_text("\n".join(lines))
    signed = ("-req", "-in", request, "-days", str(days), "-extfile", listed)
    openssl("x509", *signed, *signer, "-out", made.certificate)
    return made


def made_certificates(tmp_path: Path) -> Certificates:
    authority = made_certificate(tmp_path, days=2)
    return Certificates(
        self_signed=made_certificate(tmp_path, days=2),
        another=made_certificate(tmp_path, days=2),
        expired=made_certificate(tmp_path, days=0),
        authority=authority,
        from_authority=made_certificate(tmp_path, days=2, issuer=authority),
    )


def _server_context(certificate: CertificateFiles) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate.certificate, certificate.key)
    return context


@final
class _Server(ThreadingTCPServer):
    def __init__(
        self, certificate: CertificateFiles, exchange: type[BaseHTTPRequestHandler]
    ) -> None:
        self._context = _server_context(certificate)
        self._handlers: list[Thread] = []
        self.faults: list[BaseException] = []
        super().__init__(("127.0.0.1", 0), exchange)

    @override
    def process_request(
        self, request: socket | tuple[bytes, socket], client_address: object
    ) -> None:
        handler = Thread(
            target=self.process_request_thread,
            args=(request, client_address),
            daemon=True,
        )
        self._handlers.append(handler)
        handler.start()

    def still_running(self) -> int:
        for handler in self._handlers:
            handler.join(LIMIT)
        return sum(handler.is_alive() for handler in self._handlers)

    @override
    def finish_request(
        self, request: socket | tuple[bytes, socket], client_address: object
    ) -> None:
        assert isinstance(request, socket)
        request.settimeout(LIMIT)
        try:
            secured = self._context.wrap_socket(request, server_side=True)
        except OSError:
            return  # the client refused the certificate
        with secured:
            super().finish_request(secured, client_address)

    @override
    def handle_error(
        self, request: socket | tuple[bytes, socket], client_address: object
    ) -> None:
        fault = sys.exception()
        # A client may hang up at any time.
        if fault is not None and not isinstance(fault, OSError):
            self.faults.append(fault)


@contextmanager
def tls_server(
    certificate: CertificateFiles,
    answer: Answer,
    *,
    arrived: list[httpx2.Request] | None = None,
) -> Generator[str]:
    class Exchange(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            request = httpx2.Request(
                self.command,
                f"https://{self.headers['Host']}{self.path}",
                headers=self.headers.items(),
                content=self.rfile.read(length),
            )
            if arrived is not None:
                arrived.append(request)
            try:
                response = answer(request)
            except LostAnswerError:
                return
            self.send_response_only(response.status_code)
            for name, value in response.headers.multi_items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(response.content)

        def do_GET(self) -> None:
            self.do_POST()

    with _Server(certificate, Exchange) as server:
        serving = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        serving.start()
        try:
            yield f"127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            serving.join(LIMIT)
            running = server.still_running()
    if server.faults:
        raise server.faults[0]
    assert not running, f"{running} requests are still being answered"


@asynccontextmanager
async def connect_proxy(
    to: str, *, asked: list[str], certificate: CertificateFiles | None = None
) -> AsyncGenerator[str]:
    async def copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except OSError:
            pass  # either side may hang up at any time
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    tunnels: list[asyncio.Task[None]] = []

    async def tunnel(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        assert task is not None
        tunnels.append(task)
        with suppress(TimeoutError, EOFError):
            async with asyncio.timeout(LIMIT):
                head = await reader.readuntil(b"\r\n\r\n")
                asked.append(head.split()[1].decode())
                address, _, port = to.partition(":")
                answers, requests = await asyncio.open_connection(address, port)
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                async with asyncio.TaskGroup() as both:
                    both.create_task(copy(reader, requests))
                    both.create_task(copy(answers, writer))

    context = None if certificate is None else _server_context(certificate)
    server = await asyncio.start_server(tunnel, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    try:
        yield f"{'http' if context is None else 'https'}://127.0.0.1:{port}"
    finally:
        server.close()
        server.close_clients()
        async with asyncio.timeout(LIMIT):
            await server.wait_closed()
            await asyncio.gather(*tunnels)
