import pytest
from fastapi.testclient import TestClient

from app.main import DASHBOARD_HTML, app

client = TestClient(app)


def test_health():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "healthy", "service": "link-analysis-api"}


def test_dashboard_served_with_security_headers():
    res = client.get("/")
    assert res.status_code == 200
    assert "Link Analysis Studio" in res.text
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"


def test_dashboard_never_injects_html():
    # Untrusted page data must be rendered with textContent / DOM APIs only.
    assert "innerHTML" not in DASHBOARD_HTML
    assert "outerHTML" not in DASHBOARD_HTML
    assert "insertAdjacentHTML" not in DASHBOARD_HTML


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://localhost/",
        "http://192.168.0.1/",
    ],
)
def test_post_rejects_internal_targets(url):
    res = client.post("/api/analyze", json={"url": url})
    assert res.status_code == 400
    assert res.json()["detail"].startswith("URL not allowed")


def test_get_rejects_internal_targets():
    res = client.get("/api/analyze", params={"url": "127.0.0.1:8000"})
    assert res.status_code == 400


def test_post_rejects_non_http_scheme():
    res = client.post("/api/analyze", json={"url": "file:///etc/passwd"})
    assert res.status_code == 422


def test_get_rejects_non_http_scheme():
    res = client.get("/api/analyze", params={"url": "ftp://example.com/"})
    assert res.status_code == 400
