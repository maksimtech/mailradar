"""A list nested in a Normattiva point is part of that point, not a point of the paragraph.

`_parse_normattiva_article` read every `pointedList-rest-akn` at any depth in a
paragraph as one of its points, so a nested "a)" was written over the point
"a)" that holds it (#209). None of the recorded Normattiva pages has nested
lists; the page here is built in the test, in their layout.
"""

from __future__ import annotations

from mailradar.law_fetcher import parse_articles


def page(points: str) -> str:
    return ('<div class="bodyTesto"><h2 class="article-num-akn" id="art_24">24</h2>'
            '<div class="art-comma-div-akn"><span class="comma-num-akn">1. </span>Intro:'
            f"{points}</div></div>")


def item(text: str) -> str:
    return f'<div class="pointedList-rest-akn">{text}</div>'


def test_a_nested_point_does_not_overwrite_the_point_that_holds_it():
    texts = parse_articles(page(item("a) primo: " + item("a) sotto-punto;"))), ("24",))
    assert texts["24(1)(a)"] == "a) primo: a) sotto-punto;"


def test_a_nested_point_is_not_a_point_of_the_paragraph():
    texts = parse_articles(page(item("a) primo: " + item("b) sotto-punto;")) + item("c) terzo.")), ("24",))
    assert "24(1)(b)" not in texts
    assert texts["24(1)(c)"] == "c) terzo."
    assert "b) sotto-punto;" in texts["24(1)(a)"]


def test_a_point_wrapped_in_a_block_is_still_found():
    """Only a list stops the search: a div around a point is not a level."""
    texts = parse_articles(page("<div>" + item("a) avvolto.") + "</div>"), ("24",))
    assert texts["24(1)(a)"] == "a) avvolto."
