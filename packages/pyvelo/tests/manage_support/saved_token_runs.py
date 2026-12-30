from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, final

from draft_helpers import stored_object
from execute_helpers import group_folder
from fake_vco import FakeVco
from pyvelo.core.json import Json
from pyvelo.manage.rights import Right
from schedule_helpers import GROUP, edit
from tls_support import Certificates
from token_command_helpers import WHO, Commands, Ran
from token_vco import LEVELS, OWNER_NAMES, LevelName, Token, TokenVco

ID: Final = LEVELS["enterprise"].owner_id
CUSTOMER: Final = OWNER_NAMES["enterprise"]
OWN, PARTNER = WHO["enterprise"], WHO["msp"]
OWN_LINE: Final = f"token: {OWN}\n"
CREATE_GROUP: Final = Right("CREATE", "OBJECT_GROUP")
GROUPS_READ: Final = "enterprise/getObjectGroups"
READING: Final = ("observe", "drift", "adopt")
LONG: Final = timedelta(days=20)


@final
class Runs:
    def __init__(
        self, commands: Commands, certificates: Certificates, tmp_path: Path
    ) -> None:
        self.commands = commands
        self.certificates = certificates
        self.fake = FakeVco(enterprise_id=ID)
        self.fake.name = CUSTOMER
        commands.vco = TokenVco(self.fake)
        self.folder = group_folder(tmp_path)
        self.state = tmp_path / "state"
        edit(
            self.folder, "target.yaml", "enterprise: example", f"enterprise: {CUSTOMER}"
        )
        self.name_vco(commands.host)

    def name_vco(self, vco: str) -> None:
        edit(self.folder, "target.yaml", "vco: vco.example.net", f"vco: {vco}")

    def save(
        self,
        level: LevelName,
        *lacks: Right,
        left: timedelta = LONG,
        certificate: str | None = None,
    ) -> Token:
        token = self.commands.vco.add_token(level)
        token.expires = datetime.now(UTC).replace(microsecond=0) + left
        token.rights -= set(lacks)
        accepted = self.certificates.self_signed.pem
        return self.commands.save_old(
            level, token=token, certificate=certificate or accepted
        )

    def __call__(self, command: str, *words: str) -> Ran:
        with_state = [] if command == "observe" else ["--state", str(self.state)]
        commit = ["--commit", "c1"] if command in ("apply", "rollback") else []
        everything = ["--all"] if command in ("adopt", "rollback") else []
        return self.commands.manage(
            command, str(self.folder), *with_state, *commit, *everything, *words
        )

    @property
    def signed_with(self) -> set[str | None]:
        return {one.credential for one in self.commands.vco.arrived}

    @property
    def group(self) -> list[dict[str, Json]]:
        return stored_object(self.fake, GROUP.name)["data"]

    def add_extra_prefix(self) -> None:
        self.group.append({**self.group[0], "ip": "10.7.0.0"})
