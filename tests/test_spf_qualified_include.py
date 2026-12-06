"""
MailRadar — a qualified include of a record that passes everyone (#199).

RFC 7208 §5.2: `~include:x`, `?include:x` and `-include:x` match when `x`
gives `pass`, and then return their own qualifier. If `x` passes every sender,
the include matches for everyone, every sender gets that qualifier, and the
domain's own `all` is never reached. #198 covered the pass include only:
`~include:` of a `+all` record under `-all` still scored `-all`, 20 points,
while receivers softfail every sender.

The recording is derived: documentation addresses and example names.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from mailradar.checker import check_spf
from mailradar.law_checker import softfail_under_enforcing_dmarc

ANY_SERVER = "any server can send as this domain!"


@pytest.mark.parametrize("domain, effective, score", [
    ("soft.example.com", "~all", 10),
    ("neutral.example.com", "?all", 5),
    ("fail.example.com", "-all", 20),
])
def test_the_qualifier_of_an_include_every_sender_matches_is_the_result(dns_replay, domain, effective, score):
    dns_replay("spf_qualified_include")
    result = check_spf(domain)

    assert result.all_mechanism == effective
    assert result.score == score
    assert not any(ANY_SERVER in issue for issue in result.issues), result.issues


def test_the_issue_names_the_include_and_what_it_pulls_in(dns_replay):
    dns_replay("spf_qualified_include")
    result = check_spf("soft.example.com")

    assert result.permissive is True
    assert result.issues == [
        "SPF uses ~all (softfail) via ~include:open.example.net, whose record matches every sender "
        "(open.example.net ends in +all) — consider -all (hardfail)"
    ]


def test_a_fail_include_that_takes_over_from_softfail_is_explained_in_a_note(dns_replay):
    dns_replay("spf_qualified_include")
    result = check_spf("fail.example.com")

    assert result.issues == []
    assert any(
        note.startswith("SPF -include:open.example.net matches every sender (open.example.net ends in +all)")
        and "~all is never reached" in note
        for note in result.notes
    ), result.notes


def test_an_open_record_one_include_deeper_is_seen_and_the_path_named(dns_replay):
    dns_replay("spf_qualified_include")
    result = check_spf("nested.example.com")

    assert result.all_mechanism == "~all"
    assert result.score == 10
    assert "open.example.net ends in +all, through mid.example.net" in result.issues[0]


def test_open_ranges_of_both_families_match_every_sender(dns_replay):
    dns_replay("spf_qualified_include")
    result = check_spf("families.example.com")

    assert result.all_mechanism == "~all"
    assert result.score == 10


def test_an_ipv4_only_open_range_leaves_ipv6_to_the_domains_all_and_the_weaker_wins(dns_replay):
    """IPv4 senders softfail at the include, IPv6 senders fail at -all: what
    any server can count on is the softfail."""
    dns_replay("spf_qualified_include")
    result = check_spf("ipv4.example.com")

    assert result.all_mechanism == "~all"
    assert result.score == 10
    assert "whose record matches every IPv4 sender" in result.issues[0]


def test_a_stronger_qualifier_on_one_family_does_not_raise_the_score(dns_replay):
    """IPv4 senders fail at the include, IPv6 senders softfail at ~all."""
    dns_replay("spf_qualified_include")
    result = check_spf("ipv4-stronger.example.com")

    assert result.all_mechanism == "~all"
    assert result.score == 10


@pytest.mark.parametrize("domain, verdict", [
    ("ipv4-no-all.example.com", "SPF has no all mechanism"),
    ("ipv4-macro-redirect.example.com", "SPF hands its verdict to redirect=%{d}.spf.example.net"),
])
def test_one_open_family_leaves_a_verdict_without_all_as_it_was(dns_replay, domain, verdict):
    """IPv6 senders reach no `all`: the default neutral, or a redirect= to a
    macro MailRadar does not follow. That is already the weaker verdict, and
    scored 0; reading the default as ?all would have raised it to 5."""
    dns_replay("spf_qualified_include")
    result = check_spf(domain)

    assert result.all_mechanism == ""
    assert result.score == 0
    assert any(issue.startswith(verdict) for issue in result.issues), result.issues


def test_a_qualified_include_behind_a_redirect_is_seen(dns_replay):
    dns_replay("spf_qualified_include")
    result = check_spf("behind-redirect.example.com")

    assert result.all_mechanism == "~all"
    assert result.score == 10
    assert "via ~include:open.example.net in redirect=qhop.example.net" in result.issues[0]


def test_a_qualified_include_of_a_closed_record_changes_nothing(dns_replay):
    dns_replay("spf_qualified_include")
    result = check_spf("closed.example.com")

    assert result.all_mechanism == "-all"
    assert result.score == 20
    assert result.issues == []
    assert result.notes == []


def test_a_pass_include_every_sender_matches_first_is_still_plus_all(dns_replay):
    """Every sender passes at include:open.example.net (#198), and none reaches
    the ~include after it."""
    dns_replay("spf_qualified_include")
    result = check_spf("after-open.example.com")

    assert result.all_mechanism == "-all"
    assert result.score == 0
    assert any(ANY_SERVER in issue for issue in result.issues)
    assert not any("~include:" in issue for issue in result.issues), result.issues


def test_a_softfail_that_comes_from_an_include_is_still_softfail_under_dmarc_reject(dns_replay):
    """Every sender softfails, as under ~all, so DMARC p=reject decides as it
    does for ~all (mailradar#141): the issue says "matches every", not "passes
    every", which keeps an open record a finding."""
    dns_replay("spf_qualified_include")
    spf = check_spf("soft.example.com")
    dmarc = SimpleNamespace(present=True, policy="reject", pct=100)

    assert softfail_under_enforcing_dmarc(SimpleNamespace(spf=spf, dmarc=dmarc)) is True
