import ssl
import subprocess
import sys
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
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
    tmp_path: Path, *, days: int, issuer: CertificateFiles | None = None
) -> CertificateFiles:
    folder = Path(tempfile.mkdtemp(dir=tmp_path))
    made = CertificateFiles(folder / "certificate.pem", folder / "key.pem")
    request, extensions = folder / "request.pem", folder / "extensions"
    curve = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1")
    named = ("-subj", f"/CN={folder.name}", "-out", request)
    openssl("req", "-new", *curve, "-nodes", "-keyout", made.key, *named)
    lines = [
        "subjectAltName=IP:127.0.0.1",
        "subjectKeyIdentifier=hash",
        "authorityKeyIdentifier=keyid",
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
    extensions.write_text("\n".join(lines))
    signed = ("-req", "-in", request, "-days", str(days), "-extfile", extensions)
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


@final
class _Server(ThreadingTCPServer):
    def __init__(
        self, certificate: CertificateFiles, exchange: type[BaseHTTPRequestHandler]
    ) -> None:
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(certificate.certificate, certificate.key)
        self.faults: list[BaseException] = []
        super().__init__(("127.0.0.1", 0), exchange)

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
    if server.faults:
        raise server.faults[0]
