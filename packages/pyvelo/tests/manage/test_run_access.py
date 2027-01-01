import asyncio
import shutil
from collections.abc import Callable
from datetime import timedelta
from typing import Final

import pytest
from draft_helpers import delete_group
from execute_helpers import GROUP_FILE, writes
from fake_vco_groups import INSERT_GROUP
from pydantic import SecretStr
from pyvelo.client import OtherEnterpriseNamedError
from pyvelo.manage.model import Target
from pyvelo.manage.rights import Right
from pyvelo.manage.tokens import Access, access
from saved_token_runs import (
    CREATE_GROUP,
    CUSTOMER,
    GROUPS_READ,
    ID,
    OWN,
    OWN_LINE,
    PARTNER,
    READING,
    Runs,
)
from schedule_edits import SPOKE_FILE
from schedule_helpers import GROUP, HUB_AND_SPOKES, edit
from state_helpers import contents
from tls_support import Certificates, tls_server
from token_command_helpers import MISTAKE, OTHER_ID, write_by_hand
from token_vco import (
    LEVELS,
    OPERATOR_LIST,
    OWN_ENTERPRISE,
    REVOKED,
    LevelName,
    Token,
)

IN_VARIABLE: Final = "token: the one in VCO_TOKEN\n"
UPDATE_GROUP: Final = Right("UPDATE", "OBJECT_GROUP")
CREATES_THE_GROUP: Final = f"create {GROUP.label}\n"
EXTRA: Final = "10.7.0.0/16"


def msp_because(why: str) -> str:
    return f"token: {PARTNER}, because\n  {OWN}: {why}\n"


def test_apply_with_a_saved_enterprise_token_and_nothing_else(runs: Runs) -> None:
    token = runs.save("enterprise")
    ran = runs("apply")
    assert (ran.status, ran.err) == (0, "")
    assert ran.out.startswith(OWN_LINE + CREATES_THE_GROUP)
    assert ran.out.count("token") == 1
    assert "MSP" not in ran.out
    assert "operator" not in ran.out
    assert runs.fake.count(INSERT_GROUP) == 1
    assert runs.signed_with == {token.value}


def test_apply_starts_with_what_plan_with_state_printed(runs: Runs) -> None:
    _, msp = runs.save("enterprise", CREATE_GROUP), runs.save("msp")
    planned = runs("plan")
    assert planned.status == 0
    lines = msp_because(f"lacks {CREATE_GROUP}")
    assert planned.out.startswith(lines + CREATES_THE_GROUP)
    assert planned.err == ""
    assert writes(runs.fake) == []
    assert not runs.state.exists()
    applied = runs("apply")
    assert (applied.status, applied.err) == (0, "")
    assert applied.out.startswith(planned.out)
    assert applied.out != planned.out
    (created,) = [
        one for one in runs.commands.vco.arrived if one.method == INSERT_GROUP
    ]
    assert (created.credential, created.params["enterpriseId"]) == (msp.value, ID)


@pytest.mark.parametrize("command", ["plan", "apply"])
def test_a_plan_that_no_saved_token_can_do_is_refused(runs: Runs, command: str) -> None:
    _, _ = runs.save("enterprise", CREATE_GROUP), runs.save("msp", CREATE_GROUP)
    assert runs(command) == (
        3,
        "",
        (
            f"refused: no saved token can do this in the enterprise {CUSTOMER}:\n"
            f"  {OWN}: lacks {CREATE_GROUP}\n"
            f"  {PARTNER}: lacks {CREATE_GROUP}\n"
        ),
    )
    assert writes(runs.fake) == []


def test_a_run_refused_by_its_plan_says_only_why(runs: Runs) -> None:
    _ = runs.save("enterprise")
    assert runs("apply").status == 0
    delete_group(runs.fake, GROUP.name)
    planned = runs("plan")
    assert (planned.status, planned.err) == (3, "")
    assert planned.out.startswith(f"refused: {GROUP.label}: ")
    applied = runs("apply")
    assert applied.status == 3
    assert applied.out.startswith(planned.out)


def test_the_variables_win_over_the_file(
    runs: Runs, in_variables: Callable[[LevelName], Token]
) -> None:
    runs.commands.path.parent.mkdir(parents=True)
    write_by_hand(runs.commands, MISTAKE)
    edit(runs.folder, "target.yaml", f"vco: {runs.commands.host}", "vco: a label")
    token = in_variables("enterprise")
    ran = runs("apply")
    assert (ran.status, ran.err) == (0, "")
    assert ran.out.startswith(IN_VARIABLE + CREATES_THE_GROUP)
    assert runs.signed_with == {token.value}
    assert [runs(one).err for one in ("observe", "drift")] == ["", ""]


@pytest.mark.parametrize("level", ["msp", "operator"])
def test_a_token_in_the_environment_can_be_of_any_level(
    runs: Runs, in_variables: Callable[[LevelName], Token], level: LevelName
) -> None:
    _ = in_variables(level)
    ran = runs("apply")
    assert (ran.status, ran.err) == (0, "")
    assert ran.out.startswith(IN_VARIABLE + CREATES_THE_GROUP)
    assert runs.fake.count(INSERT_GROUP) == 1
    assert runs("drift") == (0, "", IN_VARIABLE)
    edit(runs.folder, "target.yaml", CUSTOMER, "Another Customer")
    assert runs("drift") == (
        3,
        "",
        "refused: the token in VCO_TOKEN sees no enterprise named Another Customer\n",
    )


@pytest.mark.parametrize("command", ["plan", "apply", "rollback", *READING])
@pytest.mark.parametrize("dead", [False, True])
def test_the_run_tells_why_the_token_in_the_environment_does_not_work(
    runs: Runs,
    in_variables: Callable[[LevelName], Token],
    command: str,
    *,
    dead: bool,
) -> None:
    token = in_variables("enterprise")
    if dead:
        token.dead = REVOKED
    else:
        token.rights = frozenset()
    ran = runs(command)
    only_err = command == "observe"
    assert ran.status == (1 if only_err else 3)
    told, silent = (ran.err, ran.out) if only_err else (ran.out, ran.err)
    assert silent == ""
    assert told.startswith("cannot read the enterprise: ")
    assert (REVOKED.message if dead else "[READ:ENTERPRISE]") in told
    assert OPERATOR_LIST not in told
    assert "MSP" not in told


@pytest.mark.parametrize(
    ("alone", "other"), [("VCO_HOST", "VCO_TOKEN"), ("VCO_TOKEN", "VCO_HOST")]
)
def test_one_variable_alone_is_an_error(
    runs: Runs, monkeypatch: pytest.MonkeyPatch, alone: str, other: str
) -> None:
    _ = runs.save("enterprise")
    monkeypatch.setenv(alone, runs.commands.host)
    ran = runs("apply")
    assert (ran.status, ran.out) == (1, "")
    assert ran.err.startswith(f"{other} is not set or empty")
    assert "saved token" in ran.err
    assert runs.commands.vco.arrived == []


@pytest.mark.parametrize("command", ["plan", "apply", "rollback", *READING])
@pytest.mark.parametrize(
    ("vco", "status"), [("lab", 1), ("https://vco.example.net/ui", 3)]
)
def test_a_vco_that_has_no_saved_token_is_explained(
    runs: Runs, vco: str, status: int, command: str
) -> None:
    _ = runs.save("enterprise")
    edit(runs.folder, "target.yaml", f"vco: {runs.commands.host}", f"vco: {vco}")
    ran = runs(command)
    assert (ran.status, ran.out) == (status, "")
    named = (
        "target.yaml",
        runs.commands.host,
        "token create ",
        "VCO_HOST",
        "VCO_TOKEN",
    )
    assert [one for one in named if one not in ran.err] == []
    assert runs.commands.vco.arrived == []


def test_a_mistake_in_the_tokens_file_refuses_the_run(runs: Runs) -> None:
    _ = runs.save("enterprise")
    write_by_hand(runs.commands, MISTAKE)
    ran = runs("apply")
    assert (ran.status, ran.out) == (3, "")
    assert ran.err.startswith(f"refused: {runs.commands.path}: ")
    assert runs.commands.vco.arrived == []


def test_the_saved_certificate_is_the_only_one_accepted(
    runs: Runs, certificates: Certificates
) -> None:
    _ = runs.save("msp")
    _ = runs.save("enterprise", certificate=certificates.another.pem)
    ran = runs("apply")
    assert (ran.status, ran.out) == (3, "")
    assert "has changed since it was accepted" in ran.err
    assert f"then run token renew {runs.commands.host} enterprise with\n" in ran.err
    assert runs.commands.vco.arrived == []


def test_what_a_run_gets_has_the_certificate_and_hides_the_token(
    runs: Runs, certificates: Certificates
) -> None:
    token = runs.save("enterprise")
    target = Target(
        kind="Target", name="lab", vco=runs.commands.host, enterprise=CUSTOMER
    )
    with access(target, trial=None) as chosen:
        assert chosen.certificate == certificates.self_signed.pem
        assert token.value not in repr(chosen)
        assert chosen.token == SecretStr(token.value)


@pytest.mark.parametrize("saved", [False, True])
@pytest.mark.parametrize(
    ("level", "expected"), [("msp", ID), ("operator", ID), ("enterprise", None)]
)
def test_a_run_with_a_token_from_above_gets_the_client_of_its_enterprise(
    runs: Runs,
    in_variables: Callable[[LevelName], Token],
    level: LevelName,
    expected: int | None,
    *,
    saved: bool,
) -> None:
    _ = runs.save(level) if saved else in_variables(level)
    target = Target(
        kind="Target", name="lab", vco=runs.commands.host, enterprise=CUSTOMER
    )

    async def enterprise_of_client(found: Access) -> int | None:
        async with found.client(read_only=False) as client:
            assert not client.read_only
            return client.own_enterprise

    with access(target, trial=None) as found:
        assert asyncio.run(enterprise_of_client(found)) == expected


@pytest.mark.parametrize("level", ["msp", "operator"])
def test_a_run_with_a_token_from_above_cannot_name_another_enterprise(
    runs: Runs, level: LevelName
) -> None:
    _ = runs.save(level)
    target = Target(
        kind="Target", name="lab", vco=runs.commands.host, enterprise=CUSTOMER
    )

    async def delete_from_another(found: Access) -> None:
        async with found.client(read_only=False) as client:
            _ = await client.edge.delete_edge(id_=1, enterprise_id=OTHER_ID)

    with access(target, trial=None) as found:
        asked = len(runs.commands.vco.arrived)
        with pytest.raises(OtherEnterpriseNamedError) as refused:
            asyncio.run(delete_from_another(found))
    assert (refused.value.own, refused.value.named) == (ID, OTHER_ID)
    assert len(runs.commands.vco.arrived) == asked


def test_a_plan_that_grew_beyond_the_token_is_refused_before_the_first_write(
    runs: Runs,
) -> None:
    own = runs.save("enterprise")
    assert runs("apply").status == 0
    own.rights -= {UPDATE_GROUP}
    _ = runs.save("msp")
    edit(runs.folder, GROUP_FILE, "prefixes: [", f"prefixes: [{EXTRA}, ")
    before, sent = contents(runs.state), writes(runs.fake)
    runs.add_extra_prefix()
    at = runs.commands.at

    def undo() -> None:
        _ = runs.group.pop()

    def undo_after_the_trial() -> None:
        at[OWN_ENTERPRISE] = undo

    at[GROUPS_READ] = undo_after_the_trial
    ran = runs("apply")
    assert (ran.status, ran.err) == (3, "")
    assert ran.out.startswith(f"{OWN_LINE}update {GROUP.label}\n")
    assert (
        "refused: the plan changed while the token was chosen, and now needs"
        f" {UPDATE_GROUP}" in ran.out
    )
    assert writes(runs.fake) == sent
    assert contents(runs.state) == before


def test_rollback_takes_the_token_that_can_write_over_the_change(runs: Runs) -> None:
    own = runs.save("enterprise")
    assert runs("apply").status == 0
    own.rights -= {UPDATE_GROUP}
    _ = runs.save("msp")
    refused = runs("rollback")
    assert (refused.status, refused.err) == (3, "")
    assert refused.out.startswith("refused: nothing drifted")
    runs.add_extra_prefix()
    ran = runs("rollback")
    assert (ran.status, ran.err) == (0, "")
    lines = msp_because(f"lacks {UPDATE_GROUP}")
    assert ran.out.startswith(f"{lines}update {GROUP.label}\n")
    assert len(runs.group) == 1


def test_comments_are_stamped_with_the_saved_user_without_a_lookup(runs: Runs) -> None:
    _ = runs.save("enterprise")
    target = (runs.folder / "target.yaml").read_text()
    shutil.rmtree(runs.folder)
    _ = shutil.copytree(HUB_AND_SPOKES, runs.folder)
    _ = (runs.folder / "target.yaml").write_text(target)
    blocks = (
        "          destination: {address_group: ut1-dc-servers}\n        action: deny\n"
    )
    edit(runs.folder, SPOKE_FILE, blocks, f"{blocks}        comments: [a]\n")
    assert runs("plan").status == 0
    assert runs("apply").status == 0
    assert LEVELS["enterprise"].username in repr(runs.fake.store.rows)
    assert not any("ApiToken" in one for one in runs.commands.vco.methods)


@pytest.mark.parametrize(
    ("left", "warned"),
    [(timedelta(days=6, hours=23), True), (timedelta(days=7, hours=1), False)],
)
def test_a_token_that_ends_soon_is_told_with_the_command(
    runs: Runs, left: timedelta, *, warned: bool
) -> None:
    token = runs.save("enterprise", left=left)
    ran = runs("apply")
    assert ran.status == 0
    host = runs.commands.host
    told = (
        f"the token for {OWN} on {host} expires on {token.expires.date()}; renew it"
        f" with:\n  python -m pyvelo.manage token renew {host} enterprise\n"
    )
    assert ran.err == (told if warned else "")


@pytest.mark.parametrize("command", READING)
def test_commands_that_read_name_a_stronger_token_on_standard_error(
    runs: Runs, command: str
) -> None:
    own = runs.save("enterprise")
    assert runs("apply").status == 0
    with_own = runs(command)
    assert with_own.err == ""
    assert "token" not in with_own.out
    own.dead = REVOKED
    msp = runs.save("msp")
    runs.commands.vco.arrived.clear()
    ran = runs(command)
    assert ran == with_own._replace(err=msp_because("does not work any more"))
    assert msp.value in runs.signed_with


def test_no_output_or_log_holds_a_token(
    runs: Runs, certificates: Certificates, caplog: pytest.LogCaptureFixture
) -> None:
    tokens = [runs.save("enterprise", CREATE_GROUP), runs.save("msp")]
    shown = [str(runs(one)) for one in ("plan", "apply", "rollback", *READING)]
    with tls_server(certificates.another, runs.commands.answer) as host:
        edit(runs.folder, "target.yaml", runs.commands.host, host)
        shown.append(str(runs("apply")))
    text = "\n".join([*shown, caplog.text])
    assert f"https://{runs.commands.host}/portal/" in caplog.text
    assert not [one for one in tokens if one.value in text]
