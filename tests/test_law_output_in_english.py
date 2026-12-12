"""The legal section of the English report is in English (mailradar#232).

The notes on the acts ("testo vigente", "testo consolidato al 19.12.2009") and
the warning that a cited provision changed since the last audit ("Il testo di
... è cambiato dall'ultimo audit", "precedente:") were printed in Italian in
an otherwise English report, and the change warning is the line that matters
most. Act names stay as published: "D.Lgs. 138/2024" and "Codice del Consumo"
are titles, not prose.
"""

from __future__ import annotations

import re

import pytest
from rich.console import Console

from mailradar.cli import _print_law_check
from mailradar.law_checker import ActStatus, Citation, LawCheckResult
from mailradar.law_fetcher import CONSUMER_CODE, DLGS_138_2024, EPRIVACY, GDPR

# Italian words the panel's own prose used; none of them is in an act's name
ITALIAN = re.compile(r"\b(testo|vigente|consolidato|cambiato|precedente|dall'ultimo|il)\b", re.IGNORECASE)

HASH = "a" * 64


def render(law) -> str:
    """The panel as the terminal would show it, wide enough not to wrap."""
    console = Console(width=200, no_color=True, force_terminal=False)
    with console.capture() as captured:
        _print_law_check(law, out=console)
    return captured.get()


def verified(*acts) -> LawCheckResult:
    return LawCheckResult(
        citations=[Citation(finding="cleartext", law=act.name, article="1", sha256=HASH,
                            version_date="2026-12-12") for act in acts],
        acts=[ActStatus(act, "verified", origin=act.source) for act in acts],
    )


@pytest.mark.parametrize("act", [EPRIVACY, DLGS_138_2024, CONSUMER_CODE], ids=lambda act: act.name)
def test_the_note_on_an_act_is_in_english(act):
    assert act.note
    assert not ITALIAN.search(act.note), act.note


def test_the_notes_say_which_text_was_read():
    assert EPRIVACY.note == "consolidated text as of 19.12.2009"
    assert DLGS_138_2024.note == "text in force"
    assert CONSUMER_CODE.note == "text in force"


def test_the_acts_keep_their_published_names():
    panel = render(verified(EPRIVACY, DLGS_138_2024, CONSUMER_CODE))
    assert "D.Lgs. 138/2024" in panel
    assert "Codice del Consumo" in panel
    assert not ITALIAN.search(panel), panel


def test_a_changed_provision_is_announced_in_english():
    law = verified(GDPR)
    law.changed = {"GDPR art. 32": "b" * 64}
    panel = render(law)
    assert "The text of GDPR art. 32 has changed since the last audit" in panel
    assert f"previous: {'b' * 64}" in panel
    assert not ITALIAN.search(panel), panel
