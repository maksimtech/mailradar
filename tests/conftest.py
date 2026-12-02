"""Shared test setup."""
import pytest


@pytest.fixture(autouse=True)
def _isolate_law_checker(tmp_path, monkeypatch):
    """No test may reach EUR-Lex or write to ~/.mailradar: the law cache goes
    to a temporary folder and every download fails."""
    from mailradar import law_fetcher

    monkeypatch.setenv("MAILRADAR_HOME", str(tmp_path / "mailradar-home"))

    def no_network(*args, **kwargs):
        raise law_fetcher.LawFetchError("network disabled in tests")

    monkeypatch.setattr(law_fetcher, "fetch_html", no_network)


@pytest.fixture(autouse=True)
def _public_resolver(monkeypatch):
    """The resolver the analysis believes it asked: the public one the DNS
    fixtures were recorded through (1.1.1.1, their `_recorded.how`).

    Without it the machine decides the outcome. The replay server is on
    127.0.0.1, the system resolver is a home router or systemd-resolved's
    127.0.0.53, and all of them are private: a domain recorded without records
    would read as a possible split-horizon view (#150) and lose its grade.
    tests/test_split_horizon.py sets a private resolver where it means one.
    """
    from mailradar import checker

    monkeypatch.setattr(checker, "system_resolver_addresses", lambda: ["1.1.1.1"])

    def no_public_resolver(name):
        # pytest.fail is not an Exception: the code under test cannot swallow it
        pytest.fail(f"a test asked the real public resolver about {name}")

    monkeypatch.setattr(checker, "public_txt", no_public_resolver)


# ─── Recorded DNS, HTTP and SMTP on 127.0.0.1 (tests/replay.py) ─────────────


@pytest.fixture(scope="session")
def trusted_ca(tmp_path_factory):
    """The CA the replay servers sign with; trusted only where SSL_CERT_FILE names it."""
    from tests.replay import CertificateAuthority

    return CertificateAuthority(tmp_path_factory.mktemp("trusted-ca"), "mailradar-test-ca")


@pytest.fixture(scope="session")
def untrusted_ca(tmp_path_factory):
    """A CA nothing trusts: a server whose certificate it signed presents one that does not verify."""
    from tests.replay import CertificateAuthority

    return CertificateAuthority(tmp_path_factory.mktemp("untrusted-ca"), "mailradar-untrusted-ca")


@pytest.fixture
def dns_replay():
    """dns_replay("fixture", ..., silent=["name TYPE", ...]) — dnspython asks a
    DNSReplayServer serving those recordings, and nobody else, until the test ends."""
    import dns.resolver

    from tests.replay import DNSReplayServer, load_dns_fixture

    servers = []
    saved = dns.resolver.default_resolver

    def start(*fixtures: str, silent=()):
        server = DNSReplayServer([m for f in fixtures for m in load_dns_fixture(f)], silent)
        servers.append(server)
        # dnspython's documented way to choose the resolver that
        # dns.resolver.resolve() uses: a real one, pointed at the local server
        dns.resolver.default_resolver = server.resolver()
        return server

    yield start
    dns.resolver.default_resolver = saved
    for server in servers:
        server.close()
    unexpected = [question for server in servers for question in server.unexpected]
    if unexpected:
        pytest.fail(f"DNS queries nobody recorded: {unexpected}")


@pytest.fixture
def http_replay(monkeypatch, trusted_ca):
    """http_replay("fixture", ..., authority=None) — httpx goes through an HTTPReplayProxy
    serving those recordings, and trusts its certificates, until the test ends. With
    `authority`, another CA signs them, and httpx still trusts only trusted_ca."""
    from tests.replay import HTTPReplayProxy, load_http_fixture

    proxies = []

    def start(*fixtures: str, authority=None):
        proxy = HTTPReplayProxy([e for f in fixtures for e in load_http_fixture(f)], authority or trusted_ca)
        proxies.append(proxy)
        for variable in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
            monkeypatch.setenv(variable, proxy.url)
        for variable in ("ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_DIR"):
            monkeypatch.delenv(variable, raising=False)
        monkeypatch.setenv("SSL_CERT_FILE", str(trusted_ca.path))
        return proxy

    yield start
    for proxy in proxies:
        proxy.close()
    unexpected = [request for proxy in proxies for request in proxy.unexpected]
    if unexpected:
        pytest.fail(f"HTTP requests nobody recorded: {unexpected}")


@pytest.fixture
def smtp_server():
    """smtp_server(mode, context=None, replies=None, refused=()) — a real SMTPServer on 127.0.0.1,
    closed when the test ends."""
    from tests.replay import SMTPServer

    servers = []

    def start(mode: str, context=None, replies=None, refused=()):
        server = SMTPServer(mode, context, replies=replies, refused=refused)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()
