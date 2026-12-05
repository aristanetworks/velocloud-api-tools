from pyvelo.engine.secrets import ChainProvider, HeldSecrets, as_provider


async def test_held_secrets_answer_what_was_put_and_nothing_else() -> None:
    held = HeldSecrets()
    key = held.put("s3cret")
    assert await held.answer(key) == "s3cret"
    assert await held.answer("other") is None
    assert "s3cret" not in repr(held)


async def test_a_chain_gives_the_first_answer() -> None:
    first, second = HeldSecrets(), HeldSecrets()
    key = second.put("two")
    chain = ChainProvider(as_provider(first), as_provider(second))
    assert await chain.value(key) == "two"
    assert await chain.value("none") is None


async def test_a_held_non_string_secret_answers_as_text() -> None:
    held = HeldSecrets()
    key = held.put(1234)
    assert await held.answer(key) == "1234"
