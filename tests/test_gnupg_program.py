"""
Which gpg `send` starts: the one in a folder PATH names in full, and no other.

Every gpg and gpgconf here is a stand-in built by the test. It writes its own
path to a file when it is started and answers with a fixed text, without
reading its input: gpgconf is given the terminal's, and would wait for it. The
user's GnuPG, keyring and passphrases are never involved, and nothing leaves
127.0.0.1. The last test alone starts the installed gpg, to ask for its
version, with an empty home of its own.
"""
from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from mailradar.checker import GPGResult
from mailradar.sender import SMTPConfig, _encrypt_with_gpg, _sign_with_gpg, _stop_gpg_daemons, send_report

WINDOWS = sys.platform == "win32"
SUFFIX = ".exe" if WINDOWS else ""
MARKS = "MAILRADAR_TEST_MARKS"
ANSWER = "-----BEGIN PGP MESSAGE-----"
KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n"
SENDER = "security@example.com"

# Windows starts a bare name only from an .exe, so a script will not do there
CSHARP = f"""
using System; using System.IO; using System.Reflection;
class StandIn {{ static int Main() {{
  File.AppendAllText(Environment.GetEnvironmentVariable("{MARKS}"),
                     Assembly.GetExecutingAssembly().Location + Environment.NewLine);
  Console.Write("{ANSWER}");
  return 0; }} }}
"""
SHELL = f"""#!/bin/sh
printf '%s\\n' "$0" >>"${MARKS}"
printf '%s' '{ANSWER}'
"""


@pytest.fixture(scope="session")
def stand_in(tmp_path_factory) -> Path:
    """The program every gpg and gpgconf of this file is a copy of."""
    folder = tmp_path_factory.mktemp("stand-in")
    if not WINDOWS:
        program = folder / "standin"
        program.write_text(SHELL, encoding="utf-8", newline="\n")
        program.chmod(0o755)
        return program
    # The C# compiler that is part of Windows (.NET Framework 4)
    compiler = Path(os.environ["SYSTEMROOT"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    source, program = folder / "standin.cs", folder / "standin.exe"
    source.write_text(CSHARP, encoding="utf-8")
    subprocess.run([str(compiler), "/nologo", f"/out:{program}", str(source)],
                   check=True, capture_output=True, timeout=120)
    return program


class Folders:
    """The folder a test runs in, another one, and which stand-ins were started."""

    def __init__(self, root: Path, stand_in: Path):
        self.stand_in = stand_in
        self.here = root / "downloads"
        # A space in the path, as in C:\Program Files\GnuPG\bin
        self.installed = root / "Program Files" / "GnuPG" / "bin"
        self.marks = root / "marks.txt"
        for folder in (self.here, self.here / "tools", self.installed):
            folder.mkdir(parents=True)

    def put(self, folder: Path, *names: str) -> None:
        for name in names:
            shutil.copy(self.stand_in, folder / (name + SUFFIX))

    @property
    def started(self) -> list[Path]:
        if not self.marks.exists():
            return []
        return [Path(line) for line in self.marks.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def folders(tmp_path, stand_in, monkeypatch) -> Folders:
    """A current folder that holds a gpg and a gpgconf, with PATH naming no folder at all."""
    made = Folders(tmp_path, stand_in)
    made.put(made.here, "gpg", "gpgconf")
    made.put(made.here / "tools", "gpg", "gpgconf")
    monkeypatch.setenv(MARKS, str(made.marks))
    monkeypatch.setenv("GNUPGHOME", str(tmp_path / "gnupg"))
    # Set to anything, it changes how Windows looks a bare name up
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "missing"))
    monkeypatch.chdir(made.here)
    return made


def _encrypt_to_fetched_key():
    return _encrypt_with_gpg("report", SENDER, KEY)


def _encrypt_to_own_keyring():
    return _encrypt_with_gpg("report", SENDER)


def _sign():
    return _sign_with_gpg("report", SENDER, secrets.token_urlsafe(16))


ROUTES = [_encrypt_to_fetched_key, _encrypt_to_own_keyring, _sign]

# What PATH says before the folders that are really there
ENTRIES = {
    "nothing": None,
    "empty": "",
    "dot": ".",
    "relative": "tools",
}


def _path(folders: Folders, entry: str, *after: Path) -> str:
    first = [] if ENTRIES[entry] is None else [ENTRIES[entry]]
    return os.pathsep.join([*first, *map(str, after)]) or str(folders.here.parent / "missing")


def test_the_stand_in_leaves_a_mark_when_it_is_started(folders):
    """The control: without it, "no mark" below could mean the stand-in does not work."""
    done = subprocess.run([str(folders.here / f"gpg{SUFFIX}")], input=b"", capture_output=True, timeout=30)

    assert done.stdout.decode() == ANSWER
    assert folders.started == [folders.here / f"gpg{SUFFIX}"]


@pytest.mark.skipif(not WINDOWS, reason="only Windows looks a bare name up in the current folder with PATH silent")
def test_windows_starts_a_bare_name_from_the_current_folder(folders):
    """The control of the "nothing" cases: the system, asked for a bare name, does start the one that is here."""
    subprocess.run(["gpg"], input=b"", capture_output=True, timeout=30)

    assert folders.started == [folders.here / "gpg.exe"]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("route", ROUTES)
def test_no_program_of_the_current_folder_is_started(folders, monkeypatch, route, entry):
    monkeypatch.setenv("PATH", _path(folders, entry))

    assert route() is None
    assert folders.started == []


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("route", ROUTES)
def test_the_installed_program_is_started_from_its_full_path(folders, monkeypatch, route, entry):
    """The inverse: GnuPG is still found, in a folder with a space in its name, whatever PATH says before it."""
    folders.put(folders.installed, "gpg", "gpgconf")
    monkeypatch.setenv("PATH", _path(folders, entry, folders.installed))

    assert route() == ANSWER
    gpg, gpgconf = (folders.installed / f"{name}{SUFFIX}" for name in ("gpg", "gpgconf"))
    assert folders.started == ([gpg, gpg, gpgconf] if route is _encrypt_to_fetched_key else [gpg])


def test_a_folder_path_names_in_full_counts_even_when_it_is_the_current_one(folders, monkeypatch):
    """Naming it in full in PATH is the user's choice, as in Go's os/exec since 1.19."""
    monkeypatch.setenv("PATH", str(folders.here))

    assert _sign() == ANSWER
    assert folders.started == [folders.here / f"gpg{SUFFIX}"]


def test_gpgconf_is_the_one_beside_gpg(folders, monkeypatch):
    """A gpgconf of another installation, first in PATH, is not the one that stops this gpg's daemons."""
    other = folders.here.parent / "other"
    other.mkdir()
    folders.put(other, "gpgconf")
    folders.put(folders.installed, "gpg", "gpgconf")
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (other, folders.installed))))

    _encrypt_to_fetched_key()

    assert folders.started[-1] == folders.installed / f"gpgconf{SUFFIX}"
    assert not [program for program in folders.started if program.parent == other]


def test_a_gpg_without_gpgconf_beside_it_still_encrypts(folders, monkeypatch):
    folders.put(folders.installed, "gpg")
    monkeypatch.setenv("PATH", str(folders.installed))

    assert _encrypt_to_fetched_key() == ANSWER
    assert folders.started == [folders.installed / f"gpg{SUFFIX}"] * 2


def test_stopping_the_daemons_of_a_gpg_that_is_gone_changes_nothing(folders):
    _stop_gpg_daemons(str(folders.installed / f"gpg{SUFFIX}"), str(folders.here))

    assert folders.started == []


@pytest.fixture
def server(smtp_server, trusted_ca, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(trusted_ca.path))
    return smtp_server("tls", trusted_ca.server_context("127.0.0.1"))


def _config(server) -> SMTPConfig:
    return SMTPConfig(host="127.0.0.1", port=server.port, username=SENDER, password=secrets.token_urlsafe(16),
                      from_email=SENDER)


def _key_found() -> GPGResult:
    return GPGResult(found=True, verified=True, uid=SENDER, raw_key=KEY)


def test_without_gpg_a_report_that_had_to_be_encrypted_is_not_sent(folders, server):
    """No gpg in PATH: "gpg-failed", and the SMTP server is not even called. Never plaintext instead."""
    result = send_report("example.com", "the report", _key_found(), config=_config(server))

    assert (result.method, result.sent, result.encrypted) == ("gpg-failed", False, False)
    assert "the report" not in result.message
    assert server.connections == 0
    assert folders.started == []


def test_without_gpg_a_report_that_had_to_be_signed_is_not_sent(folders, server):
    result = send_report("example.com", "the report", GPGResult(), config=_config(server),
                         sign=True, sign_email=SENDER, sign_passphrase=secrets.token_urlsafe(16))

    assert (result.method, result.sent) == ("sign-failed", False)
    assert server.connections == 0
    assert folders.started == []


def test_with_gpg_the_same_report_is_delivered_encrypted(folders, server, monkeypatch):
    """The inverse of the two above: the same server does get the message when gpg is in PATH."""
    folders.put(folders.installed, "gpg", "gpgconf")
    monkeypatch.setenv("PATH", str(folders.installed))

    result = send_report("example.com", "the report", _key_found(), config=_config(server))

    assert (result.method, result.sent, result.encrypted) == ("gpg-encrypted", True, True)
    assert server.connections == 1
    assert {program.parent for program in folders.started} == {folders.installed}


@pytest.mark.skipif(shutil.which("gpg") is None, reason="GnuPG is not installed on this machine")
def test_the_gpg_installed_on_this_machine_is_found(tmp_path, monkeypatch):
    from mailradar.sender import _gpg_program

    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    monkeypatch.setenv("GNUPGHOME", str(empty))

    program = _gpg_program()

    assert os.path.isabs(program)
    assert os.path.samefile(program, shutil.which("gpg"))
    done = subprocess.run([program, "--version"], capture_output=True, timeout=30)
    assert done.stdout.startswith(b"gpg (GnuPG")
