from typing import final

from pyvelo.engine.secrets import Decrypt, DecryptRefused, SecretProvider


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
