"""
MailRadar — SPF records that receivers cannot evaluate.

RFC 7208 §4.6: a syntax error anywhere in the record makes check_host() return
permerror at once, and §5.2 does the same for an `include:` whose target has no
SPF record. A permerror means receivers apply no SPF at all, so a record that
says `-all` and has one bad term protects nothing. MailRadar dropped such terms
and kept scoring the rest, and an `-al` typo even read as "no all mechanism".
"""
from __future__ import annotations

import pytest

from mailradar.checker import check_spf


class TestSyntaxErrors:

    @pytest.mark.parametrize("domain, term", [
        ("unknown-mechanism.example.com", "foo:bar"),
        ("not-a-name.example.com", "1x"),
        ("all-typo.example.com", "-al"),
        ("all-semicolon.example.com", "-all;"),
    ])
    def test_a_term_that_is_not_spf_is_a_permerror(self, dns_replay, domain, term):
        dns_replay("spf_syntax_errors")
        result = check_spf(domain)
        assert result.permerror is True
        assert result.score == 0
        # The issue shows the term, so the owner knows what to fix
        assert any(term in issue and "permerror" in issue for issue in result.issues)

    @pytest.mark.parametrize("domain", ["all-typo.example.com", "all-semicolon.example.com"])
    def test_a_typo_of_all_is_not_reported_as_a_missing_all(self, dns_replay, domain):
        """`-al` and `-all;` are not "no all mechanism — add one": the owner wrote
        one, and the record is a permerror, not neutral."""
        dns_replay("spf_syntax_errors")
        result = check_spf(domain)
        assert not any("no all mechanism" in issue for issue in result.issues)

    def test_redirect_twice_is_a_permerror(self, dns_replay):
        """RFC 7208 §6: redirect= may appear once. No query is made for either
        target: the record fails before evaluation."""
        server = dns_replay("spf_syntax_errors")
        result = check_spf("two-redirects.example.com")
        assert result.permerror is True
        assert result.score == 0
        assert any("redirect=" in issue and "permerror" in issue for issue in result.issues)
        assert server.queries == ["two-redirects.example.com. TXT"]

    @pytest.mark.parametrize("domain, term", [
        ("a-cidr.example.com", "a/33"),
        ("mx-cidr6.example.com", "mx//129"),
        ("mx-semicolon.example.com", "mx;"),
        ("include-empty.example.com", "include:"),
        ("exists-bare.example.com", "exists"),
        ("redirect-qualified.example.com", "-redirect=a.example.net"),
        ("redirect-empty.example.com", "redirect="),
    ])
    def test_a_known_name_in_a_form_spf_does_not_allow_is_a_permerror(self, dns_replay, domain, term):
        dns_replay("spf_syntax_forms")
        result = check_spf(domain)
        assert result.permerror is True
        assert result.score == 0
        assert any(f"term {term} " in issue and "permerror" in issue for issue in result.issues)

    def test_a_qualifier_on_a_modifier_is_named_as_such(self, dns_replay):
        """`-redirect=` is not an unknown mechanism: it is redirect= with a
        qualifier, which only mechanisms take (RFC 7208 §4.6.1)."""
        dns_replay("spf_syntax_forms")
        result = check_spf("redirect-qualified.example.com")
        assert any("qualifier" in issue for issue in result.issues)

    def test_every_allowed_form_stays_valid(self, dns_replay):
        """a/24, mx//64, a:domain/24//64, an upper-case name, ptr with and without a
        domain, an IPv4-mapped ip6, ip4 with and without a prefix length, exp=:
        a false permerror would take every point from a record that works."""
        dns_replay("spf_syntax_forms")
        result = check_spf("valid-forms.example.com")
        assert result.permerror is False
        assert result.issues == []
        assert result.score == 20

    def test_an_unknown_modifier_is_allowed(self, dns_replay):
        """RFC 7208 §6: `name=value` with an unknown name is ignored, not an error."""
        dns_replay("spf_syntax_errors")
        result = check_spf("unknown-modifier.example.com")
        assert result.permerror is False
        assert result.score == 20
        assert result.issues == []


class TestTermsAfterAll:
    """RFC 7208 §5.1: "Mechanisms after "all" will never be tested. Mechanisms
    listed after "all" MUST be ignored." MailRadar went on past `all`: it counted
    the lookups after it and followed the includes, so an include of a name with
    no SPF record, written after `-all`, made the record a permerror that
    receivers never see. The recording holds no answer for any name written
    after `all`: asking for one fails the test."""

    def test_an_include_after_all_is_not_followed(self, dns_replay):
        server = dns_replay("spf_after_all")
        result = check_spf("include-after-all.example.com")
        assert result.permerror is False
        assert result.all_mechanism == "-all"
        assert result.score == 20
        assert result.issues == []
        assert server.queries == ["include-after-all.example.com. TXT"]

    def test_lookups_after_all_are_not_counted(self, dns_replay):
        """Eleven `a` after `-all` would be one past the limit of §4.6.4."""
        dns_replay("spf_after_all")
        result = check_spf("lookups-after-all.example.com")
        assert result.permerror is False
        assert result.lookups == 0
        assert result.score == 20

    def test_an_include_after_all_in_an_included_record_is_not_followed(self, dns_replay):
        """The realistic case: an ESP keeps an old include after its own ~all,
        and the customer who includes the ESP was reported as having no SPF."""
        server = dns_replay("spf_after_all")
        result = check_spf("customer.example.com")
        assert result.permerror is False
        assert result.all_mechanism == "-all"
        assert result.lookups == 1
        assert "old.example.org. TXT" not in server.queries

    def test_a_syntax_error_after_all_is_still_a_permerror(self, dns_replay):
        """§4.6: the whole record is checked before it is evaluated."""
        dns_replay("spf_after_all")
        result = check_spf("syntax-after-all.example.com")
        assert result.permerror is True
        assert any("foo:bar" in issue for issue in result.issues)


class TestInvalidRanges:
    """RFC 7208 §5.6: `ip4-cidr-length = "/" ("0" / %x31-39 0*1DIGIT)`, and the
    same for ip6 with up to three digits. Python's ip_network also takes a
    netmask, a hostmask, a leading zero and a zone id: none of them is SPF."""

    @pytest.mark.parametrize("domain, term", [
        ("netmask.example.com", "ip4:192.0.2.0/255.255.255.0"),
        ("hostmask.example.com", "ip4:192.0.2.0/0.0.0.255"),
        ("leading-zero.example.com", "ip4:192.0.2.0/027"),
        ("leading-zero6.example.com", "ip6:2001:db8::/064"),
        ("too-long.example.com", "ip4:192.0.2.0/33"),
        ("zone-id.example.com", "ip6:2001:db8::1%eth0/64"),
    ])
    def test_a_range_outside_the_abnf_is_a_permerror(self, dns_replay, domain, term):
        dns_replay("spf_ranges_invalid")
        result = check_spf(domain)
        assert result.permerror is True
        assert result.score == 0
        assert any(term in issue and "permerror" in issue for issue in result.issues)
        # Not a range this can say anything about either
        assert not any("authorises all of" in note for note in result.notes)


class TestIncludeTarget:
    """RFC 7208 §5.2: an include whose target has no SPF record, or more than
    one, is a permerror whenever it is evaluated. Common after a change of
    provider: the old provider's include stays, and its name no longer
    publishes SPF. It scored 20 and said nothing."""

    def test_an_include_without_spf_is_a_permerror(self, dns_replay):
        """_spf.example.net has no TXT record, as recorded in dns/example_net.json."""
        dns_replay("spf_include_without_spf", "example_net")
        result = check_spf("example.com")
        assert result.permerror is True
        assert result.score == 0
        assert any("include:_spf.example.net" in issue and "permerror" in issue
                   for issue in result.issues)

    def test_an_include_with_two_records_is_a_permerror(self, dns_replay):
        dns_replay("spf_include_two_records")
        result = check_spf("example.com")
        assert result.permerror is True
        assert result.score == 0
        assert any("include:two.example.net" in issue and "permerror" in issue
                   for issue in result.issues)

    def test_an_include_that_gets_no_answer_is_not_verified(self, dns_replay):
        """A lookup nobody answered is not a record that is missing: the check
        stays "not verified", it does not become a permerror."""
        dns_replay("spf_include_without_spf", silent=["_spf.example.net TXT"])
        result = check_spf("example.com")
        assert result.error
        assert result.permerror is False

    def test_a_syntax_error_in_the_included_record_is_a_permerror(self, dns_replay):
        """§4.6 holds for every record evaluated: the included record's permerror
        is the include's (§5.2), and so the domain's."""
        dns_replay("spf_include_syntax_error")
        result = check_spf("example.com")
        assert result.permerror is True
        assert result.score == 0
        assert any("include:bad.example.net" in issue and "foo:bar" in issue
                   for issue in result.issues)


class TestMechanismWrittenAsModifier:
    """`include=_spf.example.net` is not `include:_spf.example.net`. RFC 7208 §6
    reads `name=value` as a modifier, and one whose name is no modifier it knows
    as an unknown modifier, which "MUST be ignored"; pyspf does the same. So the
    record is `v=spf1 -all` to every receiver: the senders it meant to authorise
    fail. MailRadar followed it as an include, counted its lookups and its ranges,
    and said nothing."""

    @pytest.mark.parametrize("domain, term, meant", [
        ("include-equals.example.com", "include=_spf.example.net", "include:_spf.example.net"),
        ("ip4-equals.example.com", "ip4=192.0.2.1", "ip4:192.0.2.1"),
        ("a-equals.example.com", "a=mail.example.com", "a:mail.example.com"),
    ])
    def test_the_owner_is_told_receivers_ignore_it(self, dns_replay, domain, term, meant):
        dns_replay("spf_mechanism_as_modifier")
        result = check_spf(domain)
        assert result.permerror is False
        assert any(term in issue and meant in issue and "ignore" in issue for issue in result.issues), \
            result.issues

    def test_it_is_not_followed_as_an_include(self, dns_replay):
        """No lookup is counted and the target is never asked for: receivers do neither."""
        server = dns_replay("spf_mechanism_as_modifier")
        result = check_spf("include-equals.example.com")
        assert result.lookups == 0
        assert server.queries == ["include-equals.example.com. TXT"]


class TestDomainSpec:
    """RFC 7208 §7.1: a domain-spec is a macro-string that ends in `.` and a
    top-level label, or in a macro; a macro is one of the letters `slodiphcrtv`,
    and `c`, `r`, `t` only in exp text (§7.2). MailRadar checked only that a
    domain was there, so `a:mail` kept 20 points where receivers answer
    permerror, and pyspf with them."""

    @pytest.mark.parametrize("domain, term", [
        ("no-tld.example.com", "a:mail"),
        ("mx-localhost.example.com", "mx:localhost"),
        ("redirect-no-tld.example.com", "redirect=mail"),
        ("numeric-tld.example.com", "a:mail.example.123"),
        ("dot-after-macro.example.com", "exists:%{i}._spf.%{d2}."),
        ("include-cidr.example.com", "include:_spf.example.com/24"),
        ("unknown-macro.example.com", "exists:%{z}.example.com"),
        ("unclosed-macro.example.com", "exists:%{i.example.com"),
        ("crt-macro.example.com", "a:%{c}.example.com"),
        ("crt-exp.example.com", "exp=%{t}.example.com"),
        ("lone-percent.example.com", "foo=%"),
    ])
    def test_a_domain_spec_rfc_7208_does_not_allow_is_a_permerror(self, dns_replay, domain, term):
        server = dns_replay("spf_domain_spec")
        result = check_spf(domain)
        assert result.permerror is True
        assert result.score == 0
        assert any(f"term {term} " in issue and "permerror" in issue for issue in result.issues)
        assert server.queries == [f"{domain}. TXT"], "the record fails before anything is looked up"

    def test_c_r_and_t_are_named_as_exp_text_only(self, dns_replay):
        dns_replay("spf_domain_spec")
        result = check_spf("crt-macro.example.com")
        assert any("%{c}" in issue and "exp" in issue for issue in result.issues)

    def test_every_allowed_macro_stays_valid(self, dns_replay):
        """Transformers, delimiters, an upper-case letter, %%, %_ and %-, a
        trailing dot, a domain-spec that ends in a macro, and a dual CIDR length
        after one: a false permerror would take every point from a record that
        works."""
        dns_replay("spf_domain_spec")
        result = check_spf("valid-macros.example.com")
        assert result.permerror is False
        assert not any("permerror" in issue for issue in result.issues)
        assert result.score == 20

    def test_a_name_that_is_not_ascii_is_not_a_domain_spec(self):
        """An internationalised name written as UTF-8, not as its A-label (xn--):
        §7.1 allows visible ASCII only."""
        from mailradar.checker import _spf_domain_spec_problem

        assert _spf_domain_spec_problem(f"m{chr(0xFC)}nchen.example") == (
            "has a character that is not visible ASCII (RFC 7208 §7.1)"
        )
        assert _spf_domain_spec_problem("xn--mnchen-3ya.example") is None
