import asyncio

import httpx
import pytest

from app.analyzer import (
    TargetHTTPError,
    _classify_link,
    _compute_seo_score,
    _normalize_domain,
    analyze_url,
)
from app.models import LinkItem, LinkSummary
from app.security import build_client


def make_summary(**overrides) -> LinkSummary:
    base = dict(
        total_links=10,
        unique_urls=10,
        internal_links=5,
        external_links=5,
        anchor_links=0,
        mailto_links=0,
        tel_links=0,
        other_links=0,
        nofollow_links=0,
        insecure_http_links=0,
        empty_anchor_text_links=0,
        broken_links_checked=0,
        broken_links_found=0,
    )
    base.update(overrides)
    return LinkSummary(**base)


# --- Domain normalisation and classification ---------------------------------


def test_domain_normalization():
    assert _normalize_domain("WWW.Example.COM") == "example.com"
    assert _normalize_domain("blog.example.com") == "blog.example.com"


@pytest.mark.parametrize(
    "href, resolved, expected",
    [
        ("/about", "https://example.com/about", "internal"),
        ("https://www.example.com/x", "https://www.example.com/x", "internal"),
        ("https://example.com:8443/x", "https://example.com:8443/x", "internal"),
        ("https://google.com", "https://google.com", "external"),
        ("https://blog.example.com", "https://blog.example.com", "external"),
        ("#section", "https://example.com/#section", "anchor"),
        ("", "https://example.com/", "anchor"),
        ("mailto:hi@example.com", "mailto:hi@example.com", "mailto"),
        ("tel:+12345", "tel:+12345", "tel"),
        ("JavaScript:void(0)", "javascript:void(0)", "javascript"),
        ("ftp://files.example.com", "ftp://files.example.com", "other"),
    ],
)
def test_link_classification(href, resolved, expected):
    assert _classify_link(href, resolved, "example.com") == expected


# --- Scoring ------------------------------------------------------------------


def test_perfect_page_scores_100():
    score, recs = _compute_seo_score(make_summary(), [])
    assert score == 100
    assert recs == [
        "Great link hygiene! Internal structure, HTTPS usage, and anchor attributes look solid."
    ]


def test_page_without_links_scores_40():
    score, recs = _compute_seo_score(make_summary(total_links=0), [])
    assert score == 40
    assert len(recs) == 1


def test_individual_penalties():
    assert _compute_seo_score(make_summary(internal_links=0), [])[0] == 80
    assert _compute_seo_score(make_summary(empty_anchor_text_links=3), [])[0] == 94
    assert _compute_seo_score(make_summary(insecure_http_links=2), [])[0] == 94
    assert _compute_seo_score(make_summary(broken_links_found=1), [])[0] == 92


def test_penalties_are_capped():
    assert _compute_seo_score(make_summary(empty_anchor_text_links=100), [])[0] == 85
    assert _compute_seo_score(make_summary(insecure_http_links=100), [])[0] == 85
    assert _compute_seo_score(make_summary(broken_links_found=100), [])[0] == 75


def test_unsafe_target_blank_penalty():
    unsafe = LinkItem(
        text="x", href="https://a.com", resolved_url="https://a.com",
        category="external", target="_blank", rel=[],
    )
    safe = unsafe.model_copy(update={"rel": ["noopener"]})
    assert _compute_seo_score(make_summary(), [unsafe, unsafe])[0] == 96
    assert _compute_seo_score(make_summary(), [safe])[0] == 100


def test_score_never_below_zero_and_all_penalties_stack():
    summary = make_summary(
        internal_links=0, empty_anchor_text_links=50,
        insecure_http_links=50, broken_links_found=50,
    )
    unsafe = LinkItem(
        text="", href="http://a.com", resolved_url="http://a.com",
        category="external", target="_blank",
    )
    score, recs = _compute_seo_score(summary, [unsafe] * 10)
    assert score == 100 - 20 - 15 - 15 - 25 - 10
    assert score >= 0
    assert len(recs) == 5


# --- End-to-end analysis with a mocked network --------------------------------

PAGE = """
<html><head><title> Test Page </title></head><body>
  <a href="/about">About us</a>
  <a href="https://www.example.com/contact">Contact</a>
  <a href="http://insecure.example.org/" target="_blank">Insecure</a>
  <a href="https://partner.example.net/" target="_blank" rel="noopener nofollow">Partner</a>
  <a href="https://broken.example.net/"><img src="x.png"></a>
  <a href="#top">Top</a>
  <a href="mailto:hi@example.com">Mail</a>
  <a href="tel:+100">Call</a>
  <a href="javascript:alert(1)">JS</a>
  <a href="http://10.0.0.1/admin">Intranet</a>
</body></html>
"""


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.host == "broken.example.net":
        return httpx.Response(404)
    if request.url.path == "/":
        return httpx.Response(200, html=PAGE)
    return httpx.Response(200)


def analyze(url, check_status=False):
    async def go():
        async with build_client(transport=httpx.MockTransport(handler)) as client:
            return await analyze_url(url, check_status=check_status, client=client)

    return asyncio.run(go())


def test_analyze_url_extracts_and_classifies(fake_dns):
    result = analyze("https://example.com/")
    s = result.summary
    assert result.page_title == "Test Page"
    assert result.http_status == 200
    assert s.total_links == 10
    assert s.internal_links == 2
    assert s.external_links == 4
    assert (s.anchor_links, s.mailto_links, s.tel_links, s.other_links) == (1, 1, 1, 1)
    assert s.nofollow_links == 1
    assert s.insecure_http_links == 2
    assert s.empty_anchor_text_links == 1
    assert s.broken_links_checked == 0
    assert {d.domain for d in result.top_external_domains} == {
        "insecure.example.org", "partner.example.net", "broken.example.net", "10.0.0.1",
    }
    # 2 insecure (-6), 1 empty anchor (-2), 1 unsafe target=_blank (-2)
    assert result.seo_health_score == 90


def test_analyze_url_status_checks_skip_private_targets(fake_dns):
    result = analyze("https://example.com/", check_status=True)
    by_url = {item.resolved_url: item for item in result.links}
    assert by_url["https://broken.example.net/"].status_code == 404
    assert by_url["https://broken.example.net/"].is_broken is True
    assert by_url["https://example.com/about"].status_code == 200
    # The private-IP link is never requested and is not reported as checked.
    assert by_url["http://10.0.0.1/admin"].status_code is None
    assert by_url["http://10.0.0.1/admin"].is_broken is None
    assert result.summary.broken_links_found == 1


def test_analyze_url_raises_on_http_error(fake_dns):
    with pytest.raises(TargetHTTPError) as exc_info:
        analyze("https://broken.example.net/")
    assert exc_info.value.status_code == 404
