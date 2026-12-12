"""
MailRadar — EU and Italian law text from EUR-Lex and Normattiva.

Downloads the acts MailRadar reports cite and extracts their articles, down to
paragraph and point: "5", "5(1)", "5(1)(a)". EU acts come from EUR-Lex (the
GDPR, the consolidated ePrivacy directive, NIS2, directive 2019/770), the
Italian Consumer Code from Normattiva, the official source of Italian law in
force. Each provision carries the SHA-256 of its
text, so a report can state exactly which wording of the law it applied.

The hash is computed on the UTF-8 text stored with it: whitespace collapsed to
single spaces, footnote references and amendment markers removed, paragraphs
of an article one per line. Anyone can recompute it from the text in
~/.mailradar/law_cache.json.

Shared by the Radar tools; the first version, in APKRadar, read the GDPR only.

EU acts are fetched from the Publications Office's Cellar service, with the
eur-lex.europa.eu page as the fallback. That page now answers every automated
request with HTTP 202 and an AWS WAF challenge, whichever act is asked for, so
it is no longer a source. The text is the same one: the provisions cited by
these tools hash identically from both, which is what the move was checked
against.
"""
from __future__ import annotations

import hashlib
import re
import time
import unicodedata
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser

import httpx

from mailradar import __version__

SOURCE_URL = "https://eur-lex.europa.eu/legal-content/{lang}/TXT/HTML/?uri=CELEX:{celex}"
# One page per article, in the version in force (!vig=)
NORMATTIVA_URL = "https://www.normattiva.it/uri-res/N2Ls?{urn}~art{article}!vig="
# The Publications Office serves the Official Journal to machines here, by
# content negotiation, and is not behind the bot challenge that now guards the
# EUR-Lex web interface. Same documents, same ELI markup, same text.
CELLAR_URL = "https://publications.europa.eu/resource/celex/{celex}"
# Negotiated, and particular about it: "text/html" answers 404 here and
# "text/html;notice=branch" answers 400. Only this type returns the act.
CELLAR_TYPE = "application/xhtml+xml"
# Cellar negotiates language in ISO 639-2; the acts are named in two letters.
CELLAR_LANGUAGES = {"IT": "ita", "EN": "eng", "FR": "fra", "DE": "deu", "ES": "spa"}
USER_AGENT = f"MailRadar/{__version__} (+https://github.com/maksimtech/mailradar)"


@dataclass(frozen=True)
class Act:
    name: str    # as cited in reports: "GDPR"
    celex: str   # EUR-Lex document number, or the NIR URN of an Italian act
    note: str = ""
    source: str = "EUR-Lex"   # or "Normattiva"

    @property
    def id_label(self) -> str:
        return "CELEX" if self.source == "EUR-Lex" else "URN"


GDPR = Act("GDPR", "32016R0679")
# The consolidated text: art. 5(3) as amended by directive 2009/136/EC, which
# requires prior consent. The 2002 original (32002L0058) only required the
# right to refuse.
EPRIVACY = Act(
    "ePrivacy dir. 2002/58/CE",
    "02002L0058-20091219",
    "consolidated text as of 19.12.2009",
)
NIS2 = Act("NIS2 dir. 2022/2555", "32022L2555")
# The directive binds the Member States; in Italy the duties of essential and important entities are in
# d.lgs. 138/2024, which transposes it (art. 24: security measures; art. 3: scope).
DLGS_138_2024 = Act(
    "D.Lgs. 138/2024",
    "urn:nir:stato:decreto.legislativo:2024-09-04;138",
    "text in force",
    source="Normattiva",
)
DIGITAL_CONTENT = Act("Contenuti digitali dir. 2019/770", "32019L0770")
# Not on EUR-Lex, which lists Italian transposition measures without their text
CONSUMER_CODE = Act(
    "Codice del Consumo D.Lgs. 206/2005",
    "urn:nir:stato:decreto.legislativo:2005-09-06;206",
    "text in force",
    source="Normattiva",
)


class LawFetchError(Exception):
    """The source could not be reached, or its page did not contain the articles.

    `source` is the source tried ("Cellar", "EUR-Lex", "Normattiva", or "Cellar
    and EUR-Lex" when the fallback failed too), and `reached` says it answered
    with a page that lacked the text: a report must not call that "unreachable".
    """

    def __init__(self, message: str, *, source: str | None = None, reached: bool = False):
        super().__init__(message)
        self.source = source
        self.reached = reached


# The version of the text normalisation, kept with each cached provision. A
# change to what the hash is computed on moves the hash of a text the law did
# not change, and the cache must tell the two apart.
#   1: until 2026-12. Normattiva's footnote references ((57)) and omissis
#      ((...)) were left in as " 57" and "...", and every (( and )) removed,
#      the law's own nested ")))" included.
#   2 (#201): markers dropped, and only the brackets Normattiva puts around amended
#      text removed.
NORMALISATION = 2


def text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utc_stamp(moment: datetime) -> str:
    """ISO 8601 UTC timestamp, e.g. 2026-09-19T14:00:00Z."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Provision:
    article: str       # "5(1)(a)"
    text: str
    sha256: str
    fetched_at: str    # when this wording was downloaded, ISO 8601 UTC
    celex: str
    normalisation: int = NORMALISATION   # how the text was normalised before hashing

    @classmethod
    def from_text(cls, article: str, text: str, fetched_at: str, celex: str) -> Provision:
        return cls(
            article=article, text=text, sha256=text_sha256(text),
            fetched_at=fetched_at, celex=celex,
        )

    @classmethod
    def from_dict(cls, data: dict) -> Provision:
        values = {key: data[key] for key in ("article", "text", "sha256", "fetched_at", "celex")}
        if not all(isinstance(value, str) for value in values.values()):
            raise TypeError("provision fields must be strings")
        # Written before the version was kept: the first normalisation
        normalisation = data.get("normalisation", 1)
        if type(normalisation) is not int:
            raise TypeError("normalisation must be a whole number")
        return cls(**values, normalisation=normalisation)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def key(self) -> tuple[str, str]:
        """Article numbers repeat across acts: 5(3) is in both the GDPR and ePrivacy."""
        return self.celex, self.article


# ─── HTML → tree ──────────────────────────────────────────────────────────────

_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}
_BLOCK = {"p", "div", "table", "tbody", "thead", "tr", "td", "th", "li", "ul", "ol", "br"}


class _Element:
    __slots__ = ("tag", "attrs", "children")

    def __init__(self, tag: str, attrs: dict):
        self.tag = tag
        self.attrs = attrs
        self.children: list[_Element | str] = []

    @property
    def classes(self) -> list[str]:
        return (self.attrs.get("class") or "").split()


class _TreeBuilder(HTMLParser):
    """Minimal DOM. Drops scripts, styles, footnote references and the
    ▼B / ▼M2 amendment markers of consolidated texts."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = _Element("#root", {})
        self._stack = [self.root]
        self._skipping = 0

    @staticmethod
    def _skip(tag: str, attrs: dict) -> bool:
        classes = (attrs.get("class") or "").split()
        return (
            tag in ("script", "style")
            # <a href="#ntr19-...">(19)</a>
            or (tag == "a" and (attrs.get("href") or "").startswith("#ntr"))
            # <p class="modref"><a>▼M2</a></p>
            or "modref" in classes
        )

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if self._skipping:
            if tag not in _VOID:
                self._skipping += 1
            return
        if self._skip(tag, attrs):
            if tag not in _VOID:
                self._skipping = 1
            return
        element = _Element(tag, attrs)
        self._stack[-1].children.append(element)
        if tag not in _VOID:
            self._stack.append(element)

    def handle_startendtag(self, tag, attrs):
        if not self._skipping:
            self._stack[-1].children.append(_Element(tag, dict(attrs)))

    def handle_endtag(self, tag):
        if self._skipping:
            if tag not in _VOID:
                self._skipping -= 1
            return
        for i in range(len(self._stack) - 1, 0, -1):
            if self._stack[i].tag == tag:
                del self._stack[i:]
                return

    def handle_data(self, data):
        if not self._skipping:
            self._stack[-1].children.append(data)


def _elements(node: _Element) -> Iterator[_Element]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed([c for c in current.children if isinstance(c, _Element)]))


def normalize_text(text: str) -> str:
    text = unicodedata.normalize("NFC", text)
    text = re.sub(r"\s+", " ", text)
    # Removing a footnote reference leaves "Consiglio ;"
    text = re.sub(r" (?=[;,.:])", "", text)
    return text.strip()


def _raw_text(node: _Element | str) -> str:
    if isinstance(node, str):
        return node
    inner = "".join(_raw_text(child) for child in node.children)
    return f" {inner} " if node.tag in _BLOCK else inner


# Normattiva's markers, which are not law text: ((57)) refers to the footnote
# "AGGIORNAMENTO (57)" at the end of the article, ((...)) stands where words
# were repealed.
_NORMATTIVA_MARK = re.compile(r"\(\((?:\d+|\.\.\.)\)\)")


def _strip_insertions(root: _Element) -> None:
    """Normattiva's insertions (`<div class="ins-akn">`) reduced to what they add to the law.

    Amended text is shown as `((…))`, the brackets at the start of the
    element's first text and at the end of its last: inside one paragraph, or
    alone in the first and last paragraphs of an amended article. Those two
    go, and a `))` in between, closing a nested reference, is the law's. An
    element that holds only a marker adds nothing and is emptied.
    """
    for element in _elements(root):
        if "ins-akn" not in element.classes:
            continue
        if _NORMATTIVA_MARK.fullmatch(re.sub(r"\s+", "", _raw_text(element))):
            element.children.clear()
            continue
        slots = [(parent, i) for parent, i in _text_slots(element) if str(parent.children[i]).strip()]
        if not slots:
            continue
        parent, i = slots[0]
        first = str(parent.children[i]).lstrip()
        if first.startswith("(("):
            parent.children[i] = first[2:]
        parent, i = slots[-1]
        last = str(parent.children[i]).rstrip()
        if last.endswith("))"):
            parent.children[i] = last[:-2]


def _text_slots(node: _Element) -> Iterator[tuple[_Element, int]]:
    """Where each text inside `node` sits, as (parent, index), in document order."""
    for i, child in enumerate(node.children):
        if isinstance(child, str):
            yield node, i
        else:
            yield from _text_slots(child)


def _text(node: _Element | str) -> str:
    return normalize_text(_raw_text(node))


# ─── Tree → provisions ────────────────────────────────────────────────────────

_PARAGRAPH_ID = re.compile(r"^\d{3}\.\d{3}$")   # <div id="005.001"> is art. 5(1)
# "1. I dati personali sono:", and the paragraphs Italian amendments insert: "3-bis. ",
# "4-ter. ", ... every Latin adverb after quater ends in -ies (quinquies, decies, terdecies)
_PARAGRAPH = re.compile(r"^(\d+(?:-(?:bis|ter|quater|[a-z]+ies))?)\. ")
_NUMBERED = re.compile(r"^(\d+)\) ")            # GDPR art. 4: "1) «dato personale»: ..."
_LETTER = re.compile(r"^([a-z]{1,4})\)$")       # table label cell: "a)"
_POINT = re.compile(r"^([a-z]{1,4})\) ")          # Normattiva point: "a) ingannevoli ..."


def _is_heading(node: _Element) -> bool:
    return any(
        c in ("oj-ti-art", "eli-title", "title-article-norm", "stitle-article-norm")
        for c in node.classes
    )


def _flatten(nodes: list) -> Iterator[_Element | str]:
    """Paragraph content as a sequence of <p>, <table> and loose text."""
    for node in nodes:
        if isinstance(node, str):
            if node.strip():
                yield node
        elif _is_heading(node):
            continue
        elif node.tag in ("div", "tbody") and not _PARAGRAPH_ID.match(node.attrs.get("id", "")):
            yield from _flatten(node.children)
        else:
            yield node


def _table_point(table: _Element) -> tuple[str, str] | None:
    """(letter, text) of a point laid out as a label cell and a text cell."""
    rows = [
        row
        for child in table.children if isinstance(child, _Element)
        for row in ([child] if child.tag == "tr" else child.children if child.tag == "tbody" else [])
        if isinstance(row, _Element) and row.tag == "tr"
    ]
    if len(rows) != 1:
        return None
    # Direct cells only: a nested table inside the text cell is part of its text
    cells = [c for c in rows[0].children if isinstance(c, _Element) and c.tag == "td"]
    if len(cells) < 2:
        return None
    label = _text(cells[0])
    match = _LETTER.match(label)
    if not match:
        return None
    content = " ".join(_text(cell) for cell in cells[1:])
    return match.group(1), normalize_text(f"{label} {content}")


def _parse_block(nodes: list, prefix: str) -> tuple[list[str], dict[str, str]]:
    """
    Split paragraph content into lines and cite-able points.

    Lettered points are tables, "a)" | "text". Numbered points (the
    definitions of GDPR art. 4) are paragraphs starting with "1)"; their own
    lettered sub-points stay part of them.
    """
    items: list[tuple[str | None, list[str]]] = []
    numbered = False
    for node in _flatten(nodes):
        point = _table_point(node) if isinstance(node, _Element) and node.tag == "table" else None
        if point is not None:
            letter, text = point
            if numbered:
                items[-1][1].append(text)
            else:
                items.append((f"{prefix}({letter})", [text]))
            continue
        text = _text(node)
        if not text:
            continue
        match = _NUMBERED.match(text)
        numbered = bool(match)
        items.append((f"{prefix}({match.group(1)})" if match else None, [text]))

    lines = [" ".join(parts) for _, parts in items]
    points = {ref: " ".join(parts) for ref, parts in items if ref}
    return lines, points


def _parse_paragraphs(groups: list[tuple[str, list]], number: str) -> dict[str, str]:
    texts: dict[str, str] = {}
    lines = []
    for paragraph, nodes in groups:
        ref = f"{number}({paragraph})"
        paragraph_lines, points = _parse_block(nodes, ref)
        texts[ref] = " ".join(paragraph_lines)
        texts.update(points)
        lines.append(texts[ref])
    texts[number] = "\n".join(lines)
    return texts


def _parse_eli_article(article: _Element, number: str) -> dict[str, str]:
    """Official Journal layout: <div id="art_5"> with a <div id="005.001"> per paragraph."""
    paragraphs = [
        e for e in _elements(article)
        if e.tag == "div" and _PARAGRAPH_ID.match(e.attrs.get("id", ""))
    ]
    if paragraphs:
        return _parse_paragraphs(
            [(str(int(div.attrs["id"].split(".")[1])), div.children) for div in paragraphs], number
        )
    lines, points = _parse_block(article.children, number)
    return {**points, number: "\n".join(lines)}


_UPDATE_PAIR = re.compile(r"\(\((.*?)\)\)", re.DOTALL)
# The halves of a pair split across elements: an inserted paragraph opens
# with (( in its number, "((2-bis.", and closes with )) after its last
# sentence, in the text. No provision opens with ((, and none closes a
# sentence with ))
_OPENING_HALF = re.compile(r"^\s*\(\(")
_CLOSING_HALF = re.compile(r"(?<=[.;:])\s*\)\)\s*$")


def _without_update_marks(text: str) -> str:
    """Normattiva's (( and )) that no insertion element carried: not part of the law.

    As a pair, opened and then closed, and a marker inside one goes whole;
    or as half of a pair, at the very start, or at the very end after a
    sentence. A `))` anywhere else closes a nested reference, "lettera b))",
    and replacing every one of them took the law's brackets too.
    """
    def unwrap(pair: re.Match) -> str:
        return " " if _NORMATTIVA_MARK.fullmatch(pair.group()) else f" {pair.group(1)} "

    text = _UPDATE_PAIR.sub(unwrap, text)
    return normalize_text(_CLOSING_HALF.sub("", _OPENING_HALF.sub(" ", text)))


def _outermost(node: _Element, cls: str) -> Iterator[_Element]:
    """The elements of class `cls` inside `node`, not those inside them.

    A paragraph's points are its outermost lists; a list inside a point is part
    of that point's text. Read at every depth, a nested "a)" was written over
    the point "a)" that holds it (#209).
    """
    for child in node.children:
        if isinstance(child, _Element):
            if cls in child.classes:
                yield child
            else:
                yield from _outermost(child, cls)


def _parse_normattiva_article(root: _Element, number: str) -> dict[str, str]:
    """
    Normattiva layout (Akoma Ntoso): <h2 class="article-num-akn" id="art_20">
    in a <div class="bodyTesto">, a <div class="art-comma-div-akn"> per
    paragraph ("comma") with its number in <span class="comma-num-akn">, and
    lettered points in <div class="pointedList-rest-akn">.
    """
    for body in _elements(root):
        if "bodyTesto" not in body.classes or not any(
            "article-num-akn" in e.classes and e.attrs.get("id") == f"art_{number}"
            for e in _elements(body)
        ):
            continue
        groups: list[tuple[str | None, str, dict[str, str]]] = []
        for comma in (e for e in _elements(body) if "art-comma-div-akn" in e.classes):
            text = _without_update_marks(_text(comma))
            if not text:
                continue
            num = next((e for e in _elements(comma) if "comma-num-akn" in e.classes), None)
            match = _PARAGRAPH.match(_without_update_marks(_text(num)) + " ") if num is not None else None
            paragraph = match.group(1) if match else None   # "3", "3-bis"
            points = {}
            for item in _outermost(comma, "pointedList-rest-akn"):
                point = _without_update_marks(_text(item))
                letter = _POINT.match(point)
                if letter and paragraph is not None:
                    points[f"{number}({paragraph})({letter.group(1)})"] = point
            groups.append((paragraph, text, points))

        texts: dict[str, str] = {}
        for paragraph, text, points in groups:
            if paragraph is not None:
                texts[f"{number}({paragraph})"] = text
            texts.update(points)
        texts[number] = "\n".join(text for _, text, _ in groups)
        return texts
    return {}


def _ends_article(node: _Element) -> bool:
    return any(
        c == "title-article-norm" or c.startswith(("hd-", "title-doc", "toc-")) or c == "footnote"
        for c in node.classes
    )


def _parse_consolidated_article(root: _Element, number: str) -> dict[str, str]:
    """
    Consolidated layout: a flat run of <p class="norm"> after
    <p class="title-article-norm">Articolo 5</p>, up to the next article.
    Paragraphs are recognised by their "1. " prefix.
    """
    for parent in _elements(root):
        children = parent.children
        for i, node in enumerate(children):
            if (
                isinstance(node, _Element)
                and "title-article-norm" in node.classes
                and _text(node) == f"Articolo {number}"
            ):
                body = []
                for sibling in children[i + 1:]:
                    if isinstance(sibling, _Element) and _ends_article(sibling):
                        break
                    body.append(sibling)
                return _split_flat_paragraphs(body, number)
    return {}


def _split_flat_paragraphs(body: list, number: str) -> dict[str, str]:
    groups: list[tuple[str, list]] = []
    intro: list = []
    for node in _flatten(body):
        match = _PARAGRAPH.match(_text(node)) if isinstance(node, _Element) and node.tag == "p" else None
        if match:
            groups.append((match.group(1), [node]))
        elif groups:
            groups[-1][1].append(node)
        else:
            intro.append(node)
    if not groups:
        lines, points = _parse_block(intro, number)
        return {**points, number: "\n".join(lines)}
    if intro:
        groups[0][1][:0] = intro
    return _parse_paragraphs(groups, number)


def parse_articles(html: str, articles: tuple[str, ...], source: str | None = None) -> dict[str, str]:
    """
    Extract articles from an EUR-Lex page (Official Journal or consolidated
    layout) or a Normattiva article page; `source` is who served it, for the
    error message.

    Returns:
        Text by reference, for each article and each of its paragraphs and
        points: {"5": ..., "5(1)": ..., "5(1)(a)": ...}.

    Raises:
        LawFetchError: an article is missing, e.g. the page is not the act.
    """
    builder = _TreeBuilder()
    builder.feed(html)
    builder.close()
    _strip_insertions(builder.root)
    by_id = {e.attrs["id"]: e for e in _elements(builder.root) if e.tag == "div" and "id" in e.attrs}

    texts: dict[str, str] = {}
    for number in articles:
        article = by_id.get(f"art_{number}")
        if article is not None:
            parsed = _parse_eli_article(article, number)
        else:
            parsed = (
                _parse_normattiva_article(builder.root, number)
                or _parse_consolidated_article(builder.root, number)
            )
        if not parsed.get(number):
            page = f"the {source} page" if source else "the page"
            raise LawFetchError(f"Article {number} not found in {page}", source=source, reached=True)
        texts.update(parsed)
    return texts


# ─── Download ─────────────────────────────────────────────────────────────────

def _source_of(url: str) -> str:
    if "normattiva.it" in url:
        return "Normattiva"
    if "publications.europa.eu" in url:
        return "Cellar"
    return "EUR-Lex"


MAX_REDIRECTS = 5
# The one host each source may redirect to: a text served from anywhere else
# would be labelled "verified against Cellar" without being Cellar's.
SOURCE_HOSTS = {
    "Cellar": "publications.europa.eu",
    "EUR-Lex": "eur-lex.europa.eu",
    "Normattiva": "www.normattiva.it",
}


# A page is read up to this size, and a fetch, redirects included, ends at this
# deadline. The largest act cited, the GDPR from Cellar, was 823981 bytes on
# 2026-10-11. The timeout bounds each read, not the whole: without a deadline a
# server sending a byte every few seconds held the audit for as long as it liked.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
FETCH_DEADLINE = 120.0


def _past(deadline: float, source: str) -> None:
    if time.monotonic() > deadline:
        raise LawFetchError(f"{source} took more than {FETCH_DEADLINE:g} s", source=source)


def _get_over_https(
    client: httpx.Client, url: str, headers: dict[str, str], source: str, deadline: float
) -> httpx.Response:
    """GET `url`, following redirects by hand, never over plain HTTP and never
    off the source's host. The response is streamed: the caller reads and closes it.

    Cellar answers its https:// URL with a 303 to an http:// one: recorded on
    2026-10-11 for the GDPR, resource/celex/32016R0679 -> 303 ->
    http://publications.europa.eu/resource/cellar/<id>/DOC_1. Followed as given,
    the act arrived in clear, and the SHA-256 printed beside a citation described
    bytes nothing had protected in transit. The same path over https:// served
    the same document, byte for byte, so such a hop is taken over HTTPS; if that
    fails, the caller's fallback to EUR-Lex applies, as for any other failure.
    """
    expected = SOURCE_HOSTS.get(source, "").encode("ascii")
    target = httpx.URL(url)
    for _ in range(MAX_REDIRECTS + 1):
        _past(deadline, source)
        if target.scheme == "http":
            target = target.copy_with(scheme="https")
        response = client.send(
            client.build_request("GET", target, headers=headers), stream=True, follow_redirects=False
        )
        if not response.is_redirect:
            return response
        response.close()
        target = response.url.join(response.headers["location"])
        # raw_host: decoding the host is what raises on one like "xn--"
        if target.raw_host != expected or target.port not in (None, 443):
            host = target.raw_host.decode("ascii", "replace") + (f":{target.port}" if target.port else "")
            raise LawFetchError(
                f"{source} redirected to {host}, not to {expected.decode('ascii')}: not followed",
                source=source,
            )
    raise LawFetchError(f"{source} redirected more than {MAX_REDIRECTS} times", source=source)


def _read_capped(response: httpx.Response, source: str, deadline: float) -> str:
    """The body as text, refused past MAX_RESPONSE_BYTES or past the deadline."""
    too_large = f"{source} sent more than {MAX_RESPONSE_BYTES} bytes"
    declared = response.headers.get("Content-Length", "")
    if declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
        raise LawFetchError(too_large, source=source)
    body = bytearray()
    for chunk in response.iter_bytes():
        body += chunk
        if len(body) > MAX_RESPONSE_BYTES:
            raise LawFetchError(too_large, source=source)
        _past(deadline, source)
    # As Response.text decodes: the charset declared, else the client's default
    encoding = response.encoding or "utf-8"
    try:
        return body.decode(encoding, errors="replace")
    except LookupError as e:
        # httpx keeps any charset codecs.lookup() knows, and base64, hex, rot13
        # and zlib are codecs but no text encodings: decode() refuses them with
        # a LookupError, which no except clause above it caught, so neither the
        # fallback nor the cache was tried (#203). Decoding as UTF-8 instead
        # would hash a text the server never vouched for.
        raise LawFetchError(
            f"{source} declared charset={encoding}, which is not a text encoding", source=source
        ) from e


def _download(client: httpx.Client, url: str, headers: dict[str, str], source: str) -> str:
    deadline = time.monotonic() + FETCH_DEADLINE
    response = _get_over_https(client, url, headers, source, deadline)
    try:
        if response.status_code != 200:
            raise LawFetchError(f"{source} answered HTTP {response.status_code}", source=source)
        return _read_capped(response, source, deadline)
    finally:
        response.close()


def fetch_html(
    url: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = 30.0,
    headers: dict | None = None,
) -> str:
    """Download a page. Anything but HTTP 200 is an error: EUR-Lex answers
    some automated requests with 202 and a JavaScript challenge."""
    source = _source_of(url)
    headers = {"User-Agent": USER_AGENT, **(headers or {})}
    try:
        if client is None:
            with httpx.Client(timeout=timeout) as own_client:
                return _download(own_client, url, headers, source)
        return _download(client, url, headers, source)
    # Not only httpx.HTTPError: a Location httpx cannot follow raises
    # httpx.InvalidURL, or idna.core.IDNAError (a ValueError) for a host such
    # as "xn--", and either one used to skip the EUR-Lex fallback and the cache.
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as e:
        raise LawFetchError(f"{source} unreachable: {e}", source=source) from e


def fetch_act_html(
    act: Act,
    lang: str = "IT",
    *,
    client: httpx.Client | None = None,
    timeout: float = 30.0,
) -> str:
    """An EU act's page, from Cellar if it answers and from EUR-Lex if not.

    The order is not a preference. eur-lex.europa.eu sits behind a WAF rule
    that answers every automated request with HTTP 202 and an empty body,
    whichever act is asked for, so it cannot be the first choice any more. It
    is kept as the fallback because a WAF rule can be relaxed again and the
    page carries the same text.

    Both failures are reported together: an error that says only "unreachable"
    turns a five-minute diagnosis into an afternoon.
    """
    return _fetch_act_page(act, lang, client=client, timeout=timeout)[0]


def _fetch_act_page(
    act: Act, lang: str, *, client: httpx.Client | None, timeout: float = 30.0
) -> tuple[str, str]:
    """(page, the source that served it): "Cellar", or "EUR-Lex" when only the fallback answered."""
    if act.source != "EUR-Lex":
        raise ValueError(f"{act.name} is published by {act.source}, which Cellar does not serve")

    language = CELLAR_LANGUAGES.get(lang.upper(), lang.lower())
    try:
        page = fetch_html(
            CELLAR_URL.format(celex=act.celex),
            client=client,
            timeout=timeout,
            headers={"Accept": CELLAR_TYPE, "Accept-Language": language},
        )
        return page, "Cellar"
    except LawFetchError as cellar_failed:
        try:
            page = fetch_html(
                SOURCE_URL.format(lang=lang, celex=act.celex), client=client, timeout=timeout
            )
            return page, "EUR-Lex"
        except LawFetchError as page_failed:
            raise LawFetchError(
                f"{cellar_failed}; and {page_failed}", source="Cellar and EUR-Lex"
            ) from page_failed


def fetch_provisions(
    act: Act,
    articles: tuple[str, ...],
    *,
    lang: str = "IT",
    now: datetime | None = None,
    client: httpx.Client | None = None,
) -> dict[str, Provision]:
    """Download `act` and return the provisions of `articles`, by reference."""
    return fetch_provisions_from(act, articles, lang=lang, now=now, client=client)[0]


def fetch_provisions_from(
    act: Act,
    articles: tuple[str, ...],
    *,
    lang: str = "IT",
    now: datetime | None = None,
    client: httpx.Client | None = None,
) -> tuple[dict[str, Provision], str]:
    """As fetch_provisions, with the source that served the text: "Cellar", "EUR-Lex" or "Normattiva".

    A report names that source, not the act's publisher: the EU texts come from Cellar, and naming EUR-Lex
    claimed a verification against a site the text did not come from.
    """
    if act.source == "Normattiva":
        texts: dict[str, str] = {}
        for article in articles:
            html = fetch_html(NORMATTIVA_URL.format(urn=act.celex, article=article), client=client)
            texts.update(parse_articles(html, (article,), "Normattiva"))
        source = "Normattiva"
    else:
        html, source = _fetch_act_page(act, lang, client=client)
        texts = parse_articles(html, articles, source)
    fetched_at = utc_stamp(now or datetime.now(UTC))
    return {
        ref: Provision.from_text(ref, text, fetched_at, act.celex)
        for ref, text in texts.items()
    }, source
