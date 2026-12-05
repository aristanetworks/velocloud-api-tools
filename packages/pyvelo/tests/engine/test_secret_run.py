from typing import final

import pytest
from pyvelo.engine.json import ABSENT, Value
from pyvelo.engine.secrets import (
    Decrypt,
    DecryptRefused,
    ProviderFailed,
    SecretCounts,
    SecretProvider,
    SecretRun,
)


@final
class _Provider:
    def __init__(self, answers: dict[str, str], asked: list[str] | None) -> None:
        self._answers = answers
        self._asked = asked

    async def value(self, key: str) -> str | None:
        if self._asked is not None:
            self._asked.append(key)
        return self._answers.get(key)


def provider_of(
    answers: dict[str, str], asked: list[str] | None = None
) -> SecretProvider:
    return _Provider(answers, asked)


def fake_decrypt(plain: dict[str, str], calls: list[str] | None = None) -> Decrypt:
    async def fake(ciphertext: str) -> str:
        if calls is not None:
            calls.append(ciphertext)
        return plain[ciphertext]

    return fake


async def refusing_decrypt(ciphertext: str) -> str:
    del ciphertext
    raise DecryptRefused


async def test_an_equal_secret_is_the_same_after_one_resolve() -> None:
    run = SecretRun(provider_of({"k": "pw"}), fake_decrypt({"{ENCRYPTED}x": "pw"}))
    assert run.same("k", "{ENCRYPTED}x") is False
    assert await run.resolve() is True
    assert run.same("k", "{ENCRYPTED}x") is True
    assert await run.resolve() is False


async def test_a_different_secret_is_not_the_same() -> None:
    run = SecretRun(provider_of({"k": "pw"}), fake_decrypt({"{ENCRYPTED}x": "other"}))
    run.same("k", "{ENCRYPTED}x")
    await run.resolve()
    assert run.same("k", "{ENCRYPTED}x") is False


async def test_plain_stored_text_is_compared_without_a_decrypt() -> None:
    calls: list[str] = []
    run = SecretRun(provider_of({"k": "pw"}), fake_decrypt({}, calls))
    run.same("k", "pw")
    await run.resolve()
    assert run.same("k", "pw") is True
    assert calls == []


@pytest.mark.parametrize("stored", [None, "", ABSENT])
async def test_nothing_stored_is_a_change_with_nothing_asked(stored: Value) -> None:
    run = SecretRun(provider_of({"k": "pw"}), fake_decrypt({}))
    assert run.same("k", stored) is False
    assert await run.resolve() is False
    assert run.counts == SecretCounts(asks=0, decrypts=0)


async def test_each_key_and_each_ciphertext_is_asked_once() -> None:
    calls: list[str] = []
    asked: list[str] = []
    run = SecretRun(
        provider_of({"k": "pw"}, asked), fake_decrypt({"{ENCRYPTED}x": "pw"}, calls)
    )
    for _ in range(3):
        run.same("k", "{ENCRYPTED}x")
    await run.resolve()
    for _ in range(3):
        assert run.same("k", "{ENCRYPTED}x") is True
    assert asked == ["k"]
    assert calls == ["{ENCRYPTED}x"]
    assert run.counts == SecretCounts(asks=1, decrypts=1)


async def test_a_key_the_provider_cannot_answer_is_missing() -> None:
    run = SecretRun(provider_of({}), fake_decrypt({}))
    run.same("k", "pw")
    await run.resolve()
    assert run.missing("k")
    assert run.same("k", "pw") is False


async def test_a_failing_provider_marks_the_key_missing() -> None:
    class Failing:
        async def value(self, key: str) -> str | None:
            raise ProviderFailed(key, 1)

    run = SecretRun(Failing(), fake_decrypt({}))
    run.same("k", "pw")
    await run.resolve()
    assert run.missing("k")


async def test_a_refused_decrypt_is_unreadable() -> None:
    run = SecretRun(provider_of({"k": "pw"}), refusing_decrypt)
    run.same("k", "{ENCRYPTED}x")
    await run.resolve()
    assert run.unreadable("k", "{ENCRYPTED}x")
    assert run.same("k", "{ENCRYPTED}x") is False


async def test_no_decrypt_makes_every_ciphertext_unreadable() -> None:
    run = SecretRun(provider_of({"k": "pw"}), None)
    run.same("k", "{ENCRYPTED}x")
    await run.resolve()
    assert run.unreadable("k", "{ENCRYPTED}x")


async def test_value_gives_the_answer_once_resolved() -> None:
    run = SecretRun(provider_of({"k": "pw"}), None)
    with pytest.raises(KeyError):
        run.value("k")
    run.same("k", "pw")
    await run.resolve()
    assert run.value("k") == "pw"


async def test_confirmed_decrypts_again_each_time() -> None:
    calls: list[str] = []
    run = SecretRun(
        provider_of({"k": "pw"}), fake_decrypt({"{ENCRYPTED}x": "pw"}, calls)
    )
    run.same("k", "{ENCRYPTED}x")
    await run.resolve()
    assert await run.confirmed("k", "{ENCRYPTED}x") is True
    assert calls == ["{ENCRYPTED}x", "{ENCRYPTED}x"]
    assert run.counts.decrypts == 2


async def test_nothing_secret_is_in_the_repr_or_a_token_repr() -> None:
    run = SecretRun(provider_of({"k": "pw"}), fake_decrypt({"{ENCRYPTED}x": "pw"}))
    run.same("k", "{ENCRYPTED}x")
    await run.resolve()
    shown = repr(run) + repr(run._token("pw"))  # pyright: ignore[reportPrivateUsage]
    assert "pw" not in shown
    assert "{ENCRYPTED}" not in shown
