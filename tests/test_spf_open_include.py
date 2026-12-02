"""
MailRadar — an include that lets every server pass (#198).

RFC 7208 §5.2: `include:` matches when the record it pulls in gives `pass`. A
record that passes every sender — `+all`, a bare `all`, `ip4:0.0.0.0/0` with
`ip6:::/0` — makes the include match for everyone, and the domain's own `-all`
is never reached. MailRadar reported that for the domain's own record and for
the targets of redirect=, and not one include down: `-all`, 20 points, no
issue, while receivers let any server send as the domain.

The recording is derived: documentation addresses and example names.
"""
from __future__ import annotations

import pytest

from mailradar.checker import check_spf

ANY_SERVER = "any server can send as this domain!"


@pytest.mark.parametrize("domain, how", [
    ("open-plus.example.com", "open.example.net ends in +all"),
    ("open-bare.example.com", "bare.example.net ends in all"),
])
def test_an_include_of_a_record_that_passes_everyone_is_plus_all(dns_replay, domain, how):
    dns_replay("spf_open_include")
    result = check_spf(domain)

    assert result.all_mechanism == "-all"
    assert result.permissive is True
    assert result.score == 0
    assert any(how in issue and ANY_SERVER in issue for issue in result.issues), result.issues


def test_open_ranges_in_an_included_record_are_seen_for_each_family(dns_replay):
    dns_replay("spf_open_include")
    result = check_spf("open-ranges.example.com")

    assert result.permissive is True
    assert result.score == 0
    open_issues = [issue for issue in result.issues if ANY_SERVER in issue]
    assert len(open_issues) == 2
    assert any("ranges.example.net has ip4:0.0.0.0/0" in issue for issue in open_issues)
    assert any("ranges.example.net has ip6:::/0" in issue for issue in open_issues)


def test_an_open_record_one_include_deeper_is_seen_and_the_path_named(dns_replay):
    dns_replay("spf_open_include")
    result = check_spf("open-nested.example.com")

    assert result.score == 0
    issue = next(issue for issue in result.issues if ANY_SERVER in issue)
    assert issue.startswith("SPF include:mid.example.net ")
    assert "open.example.net ends in +all" in issue
    assert "through mid.example.net" in issue


def test_an_open_include_behind_a_redirect_is_seen(dns_replay):
    dns_replay("spf_open_include")
    result = check_spf("open-behind-redirect.example.com")

    assert result.score == 0
    assert any("open.example.net ends in +all" in issue for issue in result.issues), result.issues


def test_a_redirect_straight_to_an_open_record_is_reported_once(dns_replay):
    """The redirect's own verdict already says it, as before."""
    dns_replay("spf_open_include")
    result = check_spf("redirect-to-open.example.com")

    assert result.all_mechanism == "+all"
    assert result.score == 0
    assert [issue for issue in result.issues if ANY_SERVER in issue] == [
        "SPF uses +all via redirect=open.example.net — any server can send as this domain!"
    ]


def test_an_include_of_a_closed_record_is_not_open(dns_replay):
    dns_replay("spf_open_include")
    result = check_spf("closed.example.com")

    assert result.all_mechanism == "-all"
    assert result.score == 20
    assert result.issues == []


def test_an_open_include_after_the_included_records_all_is_never_reached(dns_replay):
    """RFC 7208 §5.1: nothing after `all` is tested, in an included record too."""
    server = dns_replay("spf_open_include")
    result = check_spf("open-after-fail.example.com")

    assert result.score == 20
    assert result.issues == []
    assert "open.example.net. TXT" not in server.queries


def test_an_open_include_under_softfail_stays_a_finding_whatever_dmarc_says(dns_replay):
    """`~all` under DMARC p=reject is a legitimate choice (mailradar#141), not
    when every sender passes before it: the exemption reads "passes every"."""
    from types import SimpleNamespace

    from mailradar.law_checker import softfail_under_enforcing_dmarc

    dns_replay("spf_open_include")
    spf = check_spf("open-softfail.example.com")
    dmarc = SimpleNamespace(present=True, policy="reject", pct=100)

    assert spf.all_mechanism == "~all"
    assert spf.score == 0
    assert softfail_under_enforcing_dmarc(SimpleNamespace(spf=spf, dmarc=dmarc)) is False
