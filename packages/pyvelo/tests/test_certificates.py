import asyncio
import ssl
from collections.abc import Callable
from contextlib import nullcontext
from socket import create_server, socket
from threading import Event
from typing import Final

import httpx2
import pytest
from pyvelo.client import VcoClient
from pyvelo.client import certificates as certificates_module
from pyvelo.client.certificates import (
    only_certificate,
    same_fingerprint,
    untrusted_certificate,
)
from pyvelo.testing import make_jsonrpc_response

from . import _tls_support
from ._tls_support import (
    LIMIT,
    CertificateFiles,
    Certificates,
    LostAnswerError,
    connect_proxy,
    openssl,
    tls_server,
)

TOKEN: Final = "invented-token"
VERSION: Final = "7.0.1.2"


def answer(_request: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json=make_jsonrpc_response({"version": VERSION}))


async def version_read(host: str, pem: str) -> object:
    verify = only_certificate(pem)
    async with VcoClient(host, TOKEN, verify_ssl=verify, timeout=LIMIT) as client:
        return (await client.system.get_version_info()).version


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "[::ffff:127.0.0.1]"],
    ids=["address", "address in brackets"],
)
async def test_a_certificate_normal_checking_refuses_is_shown(
    certificates: Certificates, address: str
) -> None:
    files = certificates.self_signed
    with tls_server(files, answer) as host:
        shown = await untrusted_certificate(host.replace("127.0.0.1", address))
    assert shown is not None
    options = ("-noout", "-fingerprint", "-sha256")
    told = openssl("x509", "-in", files.certificate, *options)
    assert shown.fingerprint == told.strip().partition("=")[2]
    assert ssl.PEM_cert_to_DER_cert(shown.pem) == ssl.PEM_cert_to_DER_cert(files.pem)


@pytest.mark.parametrize("named", ["127.0.0.1", "localhost"])
async def test_only_a_name_the_certificate_lacks_makes_a_trusted_one_shown(
    certificates: Certificates, monkeypatch: pytest.MonkeyPatch, named: str
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(certificates.authority.certificate))
    with tls_server(certificates.from_authority, answer) as host:
        shown = await untrusted_certificate(host.replace("127.0.0.1", named))
    assert (shown is None) == (named == "127.0.0.1")


@pytest.mark.parametrize(
    "kind",
    [lambda made: made.self_signed, lambda made: made.from_authority],
    ids=["self-signed", "private authority"],
)
async def test_only_the_accepted_certificate_connects(
    certificates: Certificates, kind: Callable[[Certificates], CertificateFiles]
) -> None:
    arrived: list[httpx2.Request] = []
    with tls_server(kind(certificates), answer, arrived=arrived) as host:
        named = host.replace("127.0.0.1", "localhost")
        shown = await untrusted_certificate(named)
        assert shown is not None
        assert arrived == []
        assert await version_read(named, shown.pem) == VERSION
    assert [request.url.path for request in arrived] == ["/portal/"]


def use_proxy(monkeypatch: pytest.MonkeyPatch, proxy: str) -> None:
    for name in ("https_proxy", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", proxy)


@pytest.mark.parametrize("secured", [False, True], ids=["http proxy", "https proxy"])
async def test_a_certificate_is_read_and_accepted_through_the_proxy(
    certificates: Certificates, monkeypatch: pytest.MonkeyPatch, *, secured: bool
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(certificates.authority.certificate))
    own = certificates.from_authority if secured else None
    files, name = certificates.self_signed, "vco.invalid"
    arrived: list[httpx2.Request] = []
    asked: list[str] = []
    with tls_server(files, answer, arrived=arrived) as host:
        async with connect_proxy(host, asked=asked, certificate=own) as proxy:
            use_proxy(monkeypatch, proxy)
            shown = await untrusted_certificate(name)
            assert arrived == []
            assert shown is not None
            assert shown.pem.split() == files.pem.split()
            assert await version_read(name, shown.pem) == VERSION
    assert {*asked} == {f"{name}:443"}


async def test_a_trusted_certificate_is_trusted_through_the_proxy(
    certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(certificates.authority.certificate))
    arrived: list[httpx2.Request] = []
    asked: list[str] = []
    with tls_server(certificates.from_authority, answer, arrived=arrived) as host:
        async with connect_proxy(host, asked=asked) as proxy:
            use_proxy(monkeypatch, proxy)
            assert await untrusted_certificate("127.0.0.1") is None
    assert arrived == []
    assert asked == ["127.0.0.1:443"]


async def test_the_certificate_of_the_proxy_is_never_shown_as_the_hosts(
    certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    with tls_server(certificates.self_signed, answer) as host:
        async with connect_proxy(
            host, asked=asked, certificate=certificates.another
        ) as proxy:
            use_proxy(monkeypatch, proxy)
            with pytest.raises(OSError, match="certificate of the proxy is refused"):
                _ = await untrusted_certificate("vco.invalid")
    assert asked == []


async def refused(served: CertificateFiles, accepted: CertificateFiles) -> None:
    arrived: list[httpx2.Request] = []
    with (
        tls_server(served, answer, arrived=arrived) as host,
        pytest.raises(httpx2.ConnectError, match="certificate verify failed"),
    ):
        _ = await version_read(host, accepted.pem)
    assert arrived == []


async def test_another_certificate_is_refused(certificates: Certificates) -> None:
    await refused(certificates.another, certificates.self_signed)


async def test_an_expired_certificate_is_refused_although_accepted(
    certificates: Certificates,
) -> None:
    await refused(certificates.expired, certificates.expired)


async def test_a_host_that_does_not_answer_is_not_a_certificate_problem() -> None:
    with socket() as unheard:
        unheard.bind(("127.0.0.1", 0))
        with pytest.raises(
            OSError, match=r"127\.0\.0\.1:\d+: All connection attempts failed"
        ):
            _ = await untrusted_certificate(f"127.0.0.1:{unheard.getsockname()[1]}")


async def test_a_host_that_hangs_up_is_not_a_certificate_problem() -> None:
    def hang_up(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    async with await asyncio.start_server(hang_up, "127.0.0.1", 0) as server:
        host = f"127.0.0.1:{server.sockets[0].getsockname()[1]}"
        with pytest.raises(OSError, match=f"^{host}: ConnectError$"):
            _ = await untrusted_certificate(host)


async def test_a_silent_host_is_given_up_while_other_work_goes_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(certificates_module, "_TIME_LIMIT", 1.0)
    with create_server(("127.0.0.1", 0)) as silent:
        port = silent.getsockname()[1]
        asking = asyncio.create_task(untrusted_certificate(f"127.0.0.1:{port}"))
        await asyncio.sleep(0.05)
        assert not asking.done()
        with pytest.raises(TimeoutError, match="did not answer in time"):
            _ = await asyncio.wait_for(asking, LIMIT)


@pytest.mark.parametrize("proxied", [False, True], ids=["direct", "proxy"])
async def test_a_cancelled_check_leaves_no_connection_open(
    monkeypatch: pytest.MonkeyPatch, *, proxied: bool
) -> None:
    with create_server(("127.0.0.1", 0)) as silent:
        silent.settimeout(LIMIT)
        host = f"127.0.0.1:{silent.getsockname()[1]}"
        async with connect_proxy(host, asked=[]) if proxied else nullcontext() as proxy:
            if proxy is not None:
                use_proxy(monkeypatch, proxy)
            asking = asyncio.create_task(untrusted_certificate(host))
            connection, _ = await asyncio.to_thread(silent.accept)
            with connection:
                connection.settimeout(LIMIT)
                assert await asyncio.to_thread(connection.recv, 65536)
                _ = asking.cancel()
                with pytest.raises(asyncio.CancelledError):
                    _ = await asking
                assert await asyncio.to_thread(connection.recv, 65536) == b""


async def test_a_malformed_host_is_an_invalid_url() -> None:
    with pytest.raises(httpx2.InvalidURL):
        _ = await untrusted_certificate("[::1")


async def test_the_server_reports_an_answer_that_never_ends(
    certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> None:
    released = Event()

    def stuck(request: httpx2.Request) -> httpx2.Response:
        _ = released.wait(LIMIT)
        return answer(request)

    async def left_unanswered() -> None:
        files = certificates.self_signed
        with tls_server(files, stuck) as host:
            verify = only_certificate(files.pem)
            async with httpx2.AsyncClient(verify=verify, timeout=0.5) as client:
                with pytest.raises(httpx2.ReadTimeout):
                    _ = await client.get(f"https://{host}")
            monkeypatch.setattr(_tls_support, "LIMIT", 0.1)

    try:
        with pytest.raises(AssertionError, match="1 requests are still being answered"):
            await left_unanswered()
    finally:
        released.set()


async def test_a_lost_answer_is_an_error_of_the_connection(
    certificates: Certificates,
) -> None:
    def lost(_request: httpx2.Request) -> httpx2.Response:
        raise LostAnswerError

    arrived: list[httpx2.Request] = []
    files = certificates.self_signed
    with (
        tls_server(files, lost, arrived=arrived) as host,
        pytest.raises(httpx2.RemoteProtocolError),
    ):
        _ = await version_read(host, files.pem)
    assert len(arrived) == 1


@pytest.mark.parametrize(
    ("other", "same"),
    [("AB:CD:0F", True), ("abcd0f", True), ("ab:cd:0f", True), ("AB:CD:0E", False)],
)
def test_a_fingerprint_is_compared_without_case_and_colons(
    other: str,
    same: bool,  # noqa: FBT001  # a parameter pytest passes by name
) -> None:
    assert same_fingerprint("AB:CD:0F", other) is same
