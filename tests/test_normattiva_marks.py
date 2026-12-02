"""
Normattiva's markers are not the law, and its brackets are only where it put them (#201).

Normattiva wraps amended text in `((` and `))`, inside a `<div class="ins-akn">`,
and uses the same element for two things that are not law text at all: `((57))`,
which points at the footnote "AGGIORNAMENTO (57)" at the end of the article, and
`((...))`, which stands where words were repealed. The text was flattened and
every `((` and `))` replaced by a space, so the hashed text of CdC 49(1)(g)
ended "del professionista; 57", and every `))` went with them, including the
one that closes a nested reference: "lettera b))" lost both.

The version of the normalisation is kept with each cached entry. An entry
normalised the old way is replaced without a "text changed" notice: its hash
moved because of this code, not of the law.

Recorded pages: normattiva_cdc_art21.html and normattiva_cdc_art49.html.
Derived ones: normattiva_cdc_art20.html with paragraph 1 rewritten, every other
byte as recorded.
"""
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from mailradar.law_cache import LawCache, merge
from mailradar.law_fetcher import NORMALISATION, Provision, parse_articles

FIXTURES = Path(__file__).parent / "fixtures"
CDC = "32005D0206"   # any act id: the cache keys on it, nothing reads it
DAY1 = "2026-09-19T14:00:00Z"
DAY2 = "2026-12-02T09:30:00Z"
PARAGRAPH_1 = "1. Le pratiche commerciali scorrette sono vietate."


def page(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def article_20_with(paragraph_1: str) -> dict[str, str]:
    html = page("normattiva_cdc_art20.html")
    assert html.count(PARAGRAPH_1[3:]) == 1
    return parse_articles(html.replace(PARAGRAPH_1[3:], paragraph_1), ("20",))


# ─── the markers ─────────────────────────────────────────────────────────────

def test_a_footnote_reference_is_not_part_of_the_text():
    t21 = parse_articles(page("normattiva_cdc_art21.html"), ("21",))
    t49 = parse_articles(page("normattiva_cdc_art49.html"), ("49",))

    assert t21["21(1)(b)"].endswith("effettuati sul prodotto;")
    assert t49["49(1)(g)"].endswith("da parte del professionista;")
    assert t49["49(1)(n)"].endswith("di cui all'articolo 65-ter;")
    for ref, text in {**t21, **t49}.items():
        assert not re.search(r"[;.] 57(\n|$)", text), ref


def test_the_amended_text_stays_without_its_brackets():
    t21 = parse_articles(page("normattiva_cdc_art21.html"), ("21",))

    assert "le caratteristiche principali del prodotto" in t21["21(1)(b)"]
    assert all("((" not in text and "))" not in text for text in t21.values())


def test_an_omissis_is_not_part_of_the_text():
    """Codice privacy 122(1) reads "informato con ((...)) modalità
    semplificate ((...))." on Normattiva, where the law in force has neither."""
    texts = article_20_with(
        'Le pratiche <div class="ins-akn" eId="ins_9">((...))</div> commerciali scorrette '
        'sono vietate <div class="ins-akn" eId="ins_10">((...))</div>.'
    )

    assert texts["20(1)"] == PARAGRAPH_1


# ─── the law's own brackets ──────────────────────────────────────────────────

@pytest.mark.parametrize("written", [
    "Le pratiche (di cui all'articolo 2, lettera b)) sono vietate.",
    "Le pratiche di cui alla lettera a))) sono vietate.",
])
def test_a_double_closing_bracket_of_the_law_is_kept(written):
    assert article_20_with(written)["20(1)"] == f"1. {written}"


def test_a_bracket_pair_outside_an_insertion_is_still_removed():
    """Without the element, `((` then `))` is still Normattiva's: a pair, open
    then closed, as the older pages wrote it."""
    texts = article_20_with("Le pratiche ((commerciali scorrette)) sono vietate ((57)).")

    assert texts["20(1)"] == PARAGRAPH_1


def test_an_inserted_paragraph_split_across_elements_is_read_and_cited():
    """Without the element, an inserted paragraph opens with `((` in its
    number and closes with `))` after its last sentence: the two halves of a
    pair in different elements. Derived: paragraph 2 renumbered 2-bis."""
    html = page("normattiva_cdc_art20.html")
    assert html.count('comma-num-akn">2. <') == html.count("gruppo di consumatori.") == 1
    html = html.replace('comma-num-akn">2. <', 'comma-num-akn">((2-bis. <')
    html = html.replace("gruppo di consumatori.", "gruppo di consumatori.))")

    texts = parse_articles(html, ("20",))

    assert texts["20(2-bis)"].startswith("2-bis. Una pratica commerciale")
    assert texts["20(2-bis)"].endswith("gruppo di consumatori.")


def test_the_law_s_double_bracket_at_the_end_of_a_text_is_kept():
    """Only after a sentence is a closing `))` Normattiva's."""
    assert article_20_with("Le pratiche di cui alla lettera b))")["20(1)"] == (
        "1. Le pratiche di cui alla lettera b))"
    )


# ─── the cache ───────────────────────────────────────────────────────────────

def test_a_provision_carries_the_normalisation_it_was_hashed_with():
    provision = Provision.from_text("49", "testo", DAY1, CDC)

    assert provision.normalisation == NORMALISATION == 2
    assert provision.to_dict()["normalisation"] == NORMALISATION
    assert Provision.from_dict(provision.to_dict()) == provision


def test_an_entry_written_before_the_version_was_kept_is_version_1():
    entry = Provision.from_text("49", "testo", DAY1, CDC).to_dict()
    del entry["normalisation"]

    assert Provision.from_dict(entry).normalisation == 1


@pytest.mark.parametrize("value", ["2", 2.0, True, None])
def test_a_version_that_is_not_a_whole_number_is_refused(value):
    entry = {**Provision.from_text("49", "testo", DAY1, CDC).to_dict(), "normalisation": value}

    with pytest.raises(TypeError):
        Provision.from_dict(entry)


def test_a_text_hashed_the_old_way_is_replaced_without_a_change_notice():
    old = replace(Provision.from_text("49(1)(g)", "del professionista; 57", DAY1, CDC), normalisation=1)
    new = Provision.from_text("49(1)(g)", "del professionista;", DAY2, CDC)

    provisions, changed = merge({old.key: old}, {new.key: new})

    assert changed == {}
    assert provisions[new.key] == new


def test_the_same_text_hashed_the_old_way_is_brought_to_the_current_version():
    """Most texts never had a marker: their hash is the same both ways. The
    entry keeps its date, and takes the current version, so that a later
    change of the law is reported."""
    old = replace(Provision.from_text("20(1)", PARAGRAPH_1, DAY1, CDC), normalisation=1)
    new = Provision.from_text("20(1)", PARAGRAPH_1, DAY2, CDC)

    provisions, changed = merge({old.key: old}, {new.key: new})

    assert changed == {}
    assert provisions[new.key].fetched_at == DAY1
    assert provisions[new.key].normalisation == NORMALISATION


def test_a_change_under_the_same_normalisation_is_still_reported():
    old = Provision.from_text("49(1)(g)", "del professionista;", DAY1, CDC)
    new = Provision.from_text("49(1)(g)", "del professionista, modificato;", DAY2, CDC)

    _, changed = merge({old.key: old}, {new.key: new})

    assert changed == {old.key: old.sha256}


def test_an_old_cache_file_is_read_and_rewritten_with_the_version(tmp_path):
    cache = LawCache(tmp_path / "law_cache.json")
    old = Provision.from_text("49(1)(g)", "del professionista; 57", DAY1, CDC).to_dict()
    del old["normalisation"]
    cache.path.write_text(json.dumps({"checked_at": DAY1, "entries": [old]}), encoding="utf-8")
    new = Provision.from_text("49(1)(g)", "del professionista;", DAY2, CDC)

    provisions, changed = cache.update({new.key: new}, checked_at=DAY2)

    assert changed == {}
    assert cache.load()[new.key] == new
