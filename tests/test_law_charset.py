"""A charset that names a codec but no text encoding is a fetch error (#203).

httpx keeps any charset `codecs.lookup` knows, and base64, hex, rot13 and zlib
are codecs but no text encodings: `bytes.decode` raises LookupError for them,
which is not a ValueError. It went past `fetch_html`, so neither the EUR-Lex
fallback nor the cache was tried, and no provision was cited. Offline: every
response here comes from httpx.MockTransport.
"""

from __future__ import annotations

import httpx
import pytest

from mailradar import law_fetcher
from mailradar.law_fetcher import LawFetchError
from mailradar.law_fetcher import fetch_html as real_fetch_html

PAGE = "<html><body>the page</body></html>"


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _declaring(charset: str) -> httpx.Response:
    return httpx.Response(200, headers={"Content-Type": f"text/html; charset={charset}"},
                          content=PAGE.encode())


@pytest.mark.parametrize("charset", ["base64", "hex", "rot13", "zlib"])
def test_a_charset_that_is_no_text_encoding_is_a_fetch_error(charset):
    client = _client(lambda request: _declaring(charset))
    with pytest.raises(LawFetchError, match=f"charset={charset}, which is not a text encoding"):
        real_fetch_html("https://eur-lex.europa.eu/x", client=client)


@pytest.mark.parametrize("charset", ["utf-8", "iso-8859-1", "no-such-charset"])
def test_a_text_charset_or_an_unknown_one_reads_as_before(charset):
    """An unknown name is not this case: httpx falls back to its default for it."""
    assert real_fetch_html("https://eur-lex.europa.eu/x", client=_client(lambda request: _declaring(charset))) == PAGE


def test_then_eur_lex_is_tried(monkeypatch):
    """Cellar declares base64 and EUR-Lex answers: the fallback applies."""
    def handler(request):
        if request.url.host == "publications.europa.eu":
            return _declaring("base64")
        return httpx.Response(200, text=PAGE)

    monkeypatch.setattr(law_fetcher, "fetch_html", real_fetch_html)   # conftest disables it
    assert law_fetcher.fetch_act_html(law_fetcher.GDPR, client=_client(handler)) == PAGE
