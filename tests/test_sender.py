"""
Tests for MailRadar sender module.
Uses mocks to avoid real SMTP connections and GPG interactions.
"""
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from mailradar.checker import GPGResult
from mailradar.sender import (
    SMTPConfig,
    _encrypt_with_gpg,
    _send_smtp,
    _sign_with_gpg,
    send_report,
)

# ─── Fixtures ───────────────────────────────────────────────────────────────

def make_smtp_config():
    return SMTPConfig(
        host="mail.infomaniak.com",
        port=465,
        username="security@maksimtech.com",
        password="test_password",
        from_email="security@maksimtech.com",
        from_name="MailRadar Test",
    )


def make_gpg_result(found=False, uid=None, verified=True):
    """A key the keyserver verified unless said otherwise: only such a key is encrypted to without confirmation."""
    result = GPGResult()
    result.found = found
    result.uid = uid
    result.verified = found and verified
    return result


@pytest.fixture
def gpg_in_path(tmp_path, monkeypatch):
    """An empty file named gpg in the only folder of PATH: enough to be found, and the mocks start nothing."""
    program = tmp_path / ("gpg.exe" if sys.platform == "win32" else "gpg")
    program.touch(mode=0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    return program


def _program(call) -> str:
    """The name of the program a mocked subprocess.run was given; its path must be a full one."""
    program = call.args[0][0]
    assert os.path.isabs(program)
    return Path(program).stem


# ─── _encrypt_with_gpg ──────────────────────────────────────────────────────

@pytest.mark.usefixtures("gpg_in_path")
def test_encrypt_with_gpg_success():
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=b"-----BEGIN PGP MESSAGE-----\ntest\n-----END PGP MESSAGE-----\n"
        )
        result = _encrypt_with_gpg("test report", "test@example.com")
        assert result is not None
        assert "PGP MESSAGE" in result


@pytest.mark.usefixtures("gpg_in_path")
def test_encrypt_with_gpg_failure():
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stdout=b"")
        result = _encrypt_with_gpg("test report", "test@example.com")
        assert result is None


@pytest.mark.usefixtures("gpg_in_path")
def test_encrypt_with_gpg_timeout():
    import subprocess
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("gpg", 30)):
        result = _encrypt_with_gpg("test report", "test@example.com")
        assert result is None


@pytest.mark.usefixtures("gpg_in_path")
def test_encrypt_with_gpg_not_found():
    with patch("subprocess.run", side_effect=FileNotFoundError):
        result = _encrypt_with_gpg("test report", "test@example.com")
        assert result is None


# ─── _sign_with_gpg ─────────────────────────────────────────────────────────

@pytest.mark.usefixtures("gpg_in_path")
def test_sign_with_gpg_success():
    with patch("getpass.getpass", return_value="test_passphrase"), \
         patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=b"-----BEGIN PGP SIGNED MESSAGE-----\ntest\n-----END PGP SIGNATURE-----\n"
        )
        result = _sign_with_gpg("test report", "security@maksimtech.com")
        assert result is not None
        assert "PGP SIGNED MESSAGE" in result


@pytest.mark.usefixtures("gpg_in_path")
def test_sign_with_gpg_failure():
    with patch("getpass.getpass", return_value="wrong_passphrase"), \
         patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=2, stdout=b"")
        result = _sign_with_gpg("test report", "security@maksimtech.com")
        assert result is None


def test_sign_with_gpg_keyboard_interrupt():
    with patch("getpass.getpass", side_effect=KeyboardInterrupt):
        result = _sign_with_gpg("test report", "security@maksimtech.com")
        assert result is None


# ─── _send_smtp ─────────────────────────────────────────────────────────────

def test_send_smtp_ssl_success():
    with patch("smtplib.SMTP_SSL") as mock_smtp:
        mock_server = MagicMock()
        mock_smtp.return_value.__enter__ = MagicMock(return_value=mock_server)
        mock_smtp.return_value.__exit__ = MagicMock(return_value=False)
        config = make_smtp_config()
        result = _send_smtp(config, "test@example.com", "Test Subject", "Test body")
        assert result is True


def test_send_smtp_failure():
    with patch("smtplib.SMTP_SSL", side_effect=Exception("Connection failed")), \
         patch("smtplib.SMTP", side_effect=Exception("Connection failed")):
        config = make_smtp_config()
        result = _send_smtp(config, "test@example.com", "Test Subject", "Test body")
        assert result is False


# ─── TLS of the SMTP connection, against a real server on 127.0.0.1 ─────────
#
# smtplib with no context verifies neither the certificate nor the host name
# (CERT_NONE): whoever sits on the path presents any certificate and reads the
# password handed to login(). These servers present real certificates; what
# they record is whether the client ever sent AUTH.

@pytest.fixture
def password() -> str:
    """A fresh secret per test: nothing hard-coded, and nothing a scanner can take for one."""
    return secrets.token_urlsafe(16)


@pytest.fixture
def untrusted_ca(tmp_path):
    """A CA nobody trusts: what someone on the path can sign a certificate with."""
    from tests.replay import CertificateAuthority

    return CertificateAuthority(tmp_path, "untrusted-ca")


def _config_for(server, password: str, use_tls: bool = True) -> SMTPConfig:
    return SMTPConfig(host="127.0.0.1", port=server.port, username="security@maksimtech.com",
                      password=password, from_email="security@maksimtech.com", use_tls=use_tls)


def _auth_sent(server) -> bool:
    return any(command.upper().startswith("AUTH") for command in server.commands)


def test_smtp_ssl_refuses_a_certificate_nobody_trusts(smtp_server, untrusted_ca, monkeypatch, password):
    """SMTP credentials must not travel over unverified TLS (smtplib defaults to CERT_NONE)."""
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    server = smtp_server("tls", untrusted_ca.server_context("127.0.0.1"))
    assert _send_smtp(_config_for(server, password), "security@example.com", "s", "body") is False
    assert server.connections == 1
    assert not _auth_sent(server), "the password went to a server whose certificate nobody trusts"


def test_smtp_ssl_refuses_a_certificate_for_another_host(smtp_server, trusted_ca, monkeypatch, password):
    """A trusted certificate issued to another name is refused too: the host name is checked."""
    monkeypatch.setenv("SSL_CERT_FILE", str(trusted_ca.path))
    server = smtp_server("tls", trusted_ca.server_context("mail.example.net"))
    assert _send_smtp(_config_for(server, password), "security@example.com", "s", "body") is False
    assert not _auth_sent(server), "the password went to a server with another host's certificate"


def test_smtp_starttls_refuses_a_certificate_nobody_trusts(smtp_server, untrusted_ca, monkeypatch, password):
    """The same defect on the STARTTLS branch: starttls() with no context verifies no certificate."""
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    server = smtp_server("starttls", untrusted_ca.server_context("127.0.0.1"))
    assert _send_smtp(_config_for(server, password, use_tls=False), "security@example.com", "s", "body") is False
    assert "STARTTLS" in [command.upper() for command in server.commands]
    assert not _auth_sent(server), "the password went over STARTTLS to an untrusted certificate"


@pytest.mark.parametrize("mode,use_tls", [("tls", True), ("starttls", False)])
def test_smtp_delivers_over_a_certificate_that_verifies(smtp_server, trusted_ca, monkeypatch, mode, use_tls, password):
    """The other side of the same check: a trusted certificate for the host goes through, and the mail with it."""
    monkeypatch.setenv("SSL_CERT_FILE", str(trusted_ca.path))
    server = smtp_server(mode, trusted_ca.server_context("127.0.0.1"))
    assert _send_smtp(_config_for(server, password, use_tls), "security@example.com", "s", "body") is True
    assert _auth_sent(server)
    assert len(server.messages) == 1


def test_smtp_gives_up_on_a_silent_server(smtp_server, monkeypatch, password):
    """No timeout: a server that accepts the connection and never answers hangs send for ever.

    SMTP_TIMEOUT is set to half a second so the test does not wait the real
    30: a configuration value, the connection and the server stay real.
    """
    import threading

    from mailradar import sender

    server = smtp_server("silent")
    monkeypatch.setattr(sender, "SMTP_TIMEOUT", 0.5, raising=False)
    outcome = []
    worker = threading.Thread(daemon=True, target=lambda: outcome.append(
        _send_smtp(_config_for(server, password), "security@example.com", "s", "body")))
    worker.start()
    worker.join(10)
    assert not worker.is_alive(), "still waiting for a silent server after 10 s: no timeout"
    assert outcome == [False]


# ─── send_report ────────────────────────────────────────────────────────────

def test_send_report_no_gpg_no_smtp():
    gpg = make_gpg_result(found=False)
    result = send_report(
        domain="example.com",
        report_text="Test report",
        gpg_result=gpg,
        config=None,
    )
    assert result.sent is False
    assert result.method == "manual"


def test_send_report_plaintext_smtp():
    gpg = make_gpg_result(found=False)
    config = make_smtp_config()
    with patch("mailradar.sender._deliver", return_value=None):
        result = send_report(
            domain="example.com",
            report_text="Test report",
            gpg_result=gpg,
            config=config,
        )
        assert result.sent is True
        assert result.method == "plaintext"


def test_send_report_gpg_encrypted():
    gpg = make_gpg_result(found=True, uid="test@example.com")
    config = make_smtp_config()
    with patch("mailradar.sender._encrypt_with_gpg", return_value="ENCRYPTED"), \
         patch("mailradar.sender._deliver", return_value=None):
        result = send_report(
            domain="example.com",
            report_text="Test report",
            gpg_result=gpg,
            config=config,
        )
        assert result.sent is True
        assert result.method == "gpg-encrypted"
        assert result.encrypted is True


def test_send_report_with_sign():
    gpg = make_gpg_result(found=False)
    config = make_smtp_config()
    with patch("mailradar.sender._sign_with_gpg", return_value="SIGNED REPORT"), \
         patch("mailradar.sender._deliver", return_value=None):
        result = send_report(
            domain="example.com",
            report_text="Test report",
            gpg_result=gpg,
            config=config,
            sign=True,
            sign_email="security@maksimtech.com",
        )
        assert result.sent is True


# ─── GPG: fetched key import & no silent plaintext downgrade ───────────────

FAKE_KEY = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n"


@pytest.mark.usefixtures("gpg_in_path")
def test_encrypt_with_public_key_imports_into_temp_keyring():
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=b"-----BEGIN PGP MESSAGE-----\n")
        result = _encrypt_with_gpg("report", "security@example.com", FAKE_KEY)

    assert result is not None
    gpg_calls = [c for c in mock_run.call_args_list if _program(c) == "gpg"]
    assert len(gpg_calls) == 2
    import_cmd = gpg_calls[0].args[0]
    encrypt_cmd = gpg_calls[1].args[0]
    assert "--import" in import_cmd
    assert gpg_calls[0].kwargs["input"] == FAKE_KEY.encode()
    homedir = import_cmd[import_cmd.index("--homedir") + 1]
    assert encrypt_cmd[encrypt_cmd.index("--homedir") + 1] == homedir
    assert encrypt_cmd[encrypt_cmd.index("--trust-model") + 1] == "always"


@pytest.mark.usefixtures("gpg_in_path")
def test_encrypt_with_public_key_import_failure():
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=2, stdout=b"")
        result = _encrypt_with_gpg("report", "security@example.com", FAKE_KEY)
    assert result is None
    # The import, and nothing after it but gpgconf stopping what it started
    assert [_program(c) for c in mock_run.call_args_list] == ["gpg", "gpgconf"]


def test_send_report_passes_fetched_key_to_encryption():
    gpg = make_gpg_result(found=True, uid="security@example.com")
    gpg.raw_key = FAKE_KEY
    with patch("mailradar.sender._encrypt_with_gpg", return_value="ENCRYPTED") as mock_enc, \
         patch("mailradar.sender._deliver", return_value=None):
        send_report("example.com", "Test report", gpg, config=make_smtp_config())
    mock_enc.assert_called_once_with("Test report", "security@example.com", FAKE_KEY)


def test_send_report_encryption_failure_does_not_send_plaintext():
    gpg = make_gpg_result(found=True, uid="security@example.com")
    with patch("mailradar.sender._encrypt_with_gpg", return_value=None), \
         patch("mailradar.sender._deliver", return_value=None) as mock_smtp:
        result = send_report("example.com", "Test report", gpg, config=make_smtp_config())
    mock_smtp.assert_not_called()
    assert result.sent is False
    assert result.encrypted is False
    assert result.method == "gpg-failed"
    assert result.recipient == "security@example.com"


def test_send_report_encryption_failure_without_smtp():
    gpg = make_gpg_result(found=True, uid="security@example.com")
    with patch("mailradar.sender._encrypt_with_gpg", return_value=None):
        result = send_report("example.com", "Test report", gpg, config=None)
    assert result.method == "gpg-failed"


def _gpg_can_generate_a_key() -> bool:
    """Whether gpg is not merely installed but usable from here.

    which("gpg") was not enough. Under Git Bash the gpg on PATH is the MSYS
    build: it works with a POSIX homedir and exits 2 on a Windows one, which is
    what tempfile hands it. The test then reported a broken encryption path
    when the only broken thing was the toolchain — so the probe does the same
    thing the test does, once, and the answer decides whether to run it.
    """
    import subprocess
    import tempfile
    binary = shutil.which("gpg")
    if binary is None:
        return False
    home = tempfile.mkdtemp(prefix="mr-probe-")
    try:
        completed = subprocess.run(
            [binary, "--batch", "--homedir", home, "--passphrase", "",
             "--pinentry-mode", "loopback", "--quick-gen-key",
             "Probe <probe@example.invalid>", "default", "default", "never"],
            capture_output=True, timeout=120,
        )
        return completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)


@pytest.mark.skipif(
    not _gpg_can_generate_a_key(),
    reason="gpg is absent, or cannot create a keyring at the path tempfile gives it",
)
def test_encrypt_with_fetched_key_real_gpg():
    """End-to-end: a key that is NOT in the user's keyring can be used."""
    import subprocess
    home = tempfile.mkdtemp(prefix="mr-")  # short path: gpg-agent socket limits
    gpg = ["gpg", "--batch", "--homedir", home]
    try:
        subprocess.run(
            gpg + ["--passphrase", "", "--pinentry-mode", "loopback",
                   "--quick-gen-key", "Test <security@example.com>",
                   "default", "default", "never"],
            check=True, capture_output=True, timeout=120,
        )
        public_key = subprocess.run(
            gpg + ["--armor", "--export", "security@example.com"],
            check=True, capture_output=True, timeout=30,
        ).stdout.decode()

        encrypted = _encrypt_with_gpg("secret report", "security@example.com", public_key)
        assert encrypted is not None
        assert "BEGIN PGP MESSAGE" in encrypted

        decrypted = subprocess.run(
            gpg + ["--decrypt"], input=encrypted.encode(),
            check=True, capture_output=True, timeout=30,
        ).stdout.decode()
        assert decrypted == "secret report"
    finally:
        subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)


# ─── gpg stays local and leaves nothing running ──────────────────────────────

@pytest.mark.usefixtures("gpg_in_path")
def test_encryption_never_lets_gpg_look_for_keys_on_the_network():
    """gpg's default `auto-key-locate local,wkd` sends an unusable key's address to WKD
    (openpgpkey.<domain>), through a dirmngr left running after the homedir is gone."""
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=b"-----BEGIN PGP MESSAGE-----\n")
        _encrypt_with_gpg("report", "security@example.com", FAKE_KEY)

    gpg_commands = [c.args[0] for c in mock_run.call_args_list if _program(c) == "gpg"]
    assert len(gpg_commands) == 2
    for command in gpg_commands:
        assert command[command.index("--auto-key-locate") + 1] == "clear,local"
        assert "--no-auto-key-retrieve" in command
    homedir = gpg_commands[0][gpg_commands[0].index("--homedir") + 1]
    last = mock_run.call_args_list[-1]
    assert _program(last) == "gpgconf"
    assert last.args[0][1:] == ["--homedir", homedir, "--kill", "all"]


def _dirmngrs() -> dict[int, str]:
    """The command line of every running dirmngr, by process id."""
    import subprocess
    import sys
    from pathlib import Path
    if sys.platform == "win32":
        listed = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_Process -Filter \"Name='dirmngr.exe'\" | "
             "ForEach-Object { \"$($_.ProcessId) $($_.CommandLine)\" }"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        pairs =[line.split(" ", 1) for line in listed.stdout.splitlines() if line.strip()]
        return {int(pid): command for pid, command in pairs}
    running = {}
    for cmdline in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            text = cmdline.read_bytes().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        if "dirmngr" in text:
            running[int(cmdline.parent.name)] = text
    return running


@pytest.mark.skipif(
    not _gpg_can_generate_a_key(),
    reason="gpg is absent, or cannot create a keyring at the path tempfile gives it",
)
def test_an_expired_key_is_refused_without_starting_dirmngr(tmp_path, monkeypatch):
    """A key that expired in 2020: gpg cannot encrypt to it, and must not go looking for another."""
    import subprocess
    home = tempfile.mkdtemp(prefix="mr-")
    gpg = ["gpg", "--batch", "--homedir", home]
    work = tmp_path / "work"
    work.mkdir()
    # mailradar's throwaway homedir is made under `work`, so a dirmngr started for it names `work`
    monkeypatch.setattr(tempfile, "tempdir", str(work))
    try:
        subprocess.run(
            gpg + ["--faked-system-time", "20200101T000000!", "--passphrase", "", "--pinentry-mode", "loopback",
                   "--quick-gen-key", "Test <security@example.com>", "default", "default", "1d"],
            check=True, capture_output=True, timeout=120,
        )
        public_key = subprocess.run(gpg + ["--armor", "--export", "security@example.com"],
                                    check=True, capture_output=True, timeout=30).stdout.decode()

        assert _encrypt_with_gpg("secret report", "security@example.com", public_key) is None
        started = {pid: line for pid, line in _dirmngrs().items() if str(work) in line}
        assert not started
    finally:
        import os
        import signal
        subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        # A dirmngr whose homedir is gone cannot be reached by gpgconf: stopped by its id
        for pid, line in _dirmngrs().items():
            if str(work) in line:
                os.kill(pid, signal.SIGTERM)
        shutil.rmtree(home, ignore_errors=True)
