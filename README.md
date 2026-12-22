# Link Analysis API

[![CI](https://github.com/Sarika1205/link-analysis-fastapi/actions/workflows/ci.yml/badge.svg)](https://github.com/Sarika1205/link-analysis-fastapi/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-async-009688)

An asynchronous FastAPI service that fetches a webpage, extracts and classifies every hyperlink, optionally checks link health concurrently, and returns a heuristic **SEO link-health score** with concrete recommendations. It ships with a small browser dashboard ("Link Analysis Studio") and interactive OpenAPI docs.

**Live demo:** https://link-analysis-fastapi.onrender.com &nbsp;·&nbsp; [API docs](https://link-analysis-fastapi.onrender.com/docs)

> The demo runs on Render's free tier, which sleeps when idle. The first request after a pause can take 30–60 seconds while the service cold-starts.

## Features

- **Link extraction and resolution:** parses every `<a>` element and resolves relative `href`s against the final URL after redirects.
- **Classification:** `internal`, `external`, `anchor`, `mailto`, `tel`, `javascript` or `other`. Internal means the same host as the page, ignoring a leading `www.` and the port.
- **Concurrent link health checks (optional):** up to 15 unique http(s) links are checked in parallel with `httpx` (`HEAD`, falling back to `GET` on 403/405).
- **SEO and hygiene audit:** flags missing anchor text, insecure `http://` links, broken links, `nofollow` links and external `target="_blank"` links that lack `rel="noopener"`/`"noreferrer"`.
- **0–100 link-health score** with human-readable recommendations.
- **Top external domains** ranked by link count.
- **Hardened outbound fetching:** SSRF protection, verified TLS, manual redirect handling, size and time limits (see [Security](#security)).
- **Web dashboard** at `/` and **Swagger UI** at `/docs`.

## API reference

### `POST /api/analyze`

| Field          | Type    | Required | Description                                                      |
| -------------- | ------- | -------- | ---------------------------------------------------------------- |
| `url`          | string  | yes      | `http` or `https` URL of the page to analyze.                    |
| `check_status` | boolean | no       | Check reachability of up to 15 extracted links. Default `false`. |

```bash
curl -X POST https://link-analysis-fastapi.onrender.com/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://httpbin.org/links/3/0", "check_status": true}'
```

Response (`200 OK`):

```json
{
  "target_url": "https://httpbin.org/links/3/0",
  "final_url": "https://httpbin.org/links/3/0",
  "page_title": "Links",
  "http_status": 200,
  "response_time_ms": 785.56,
  "seo_health_score": 100,
  "seo_recommendations": [
    "Great link hygiene! Internal structure, HTTPS usage, and anchor attributes look solid."
  ],
  "summary": {
    "total_links": 2,
    "unique_urls": 2,
    "internal_links": 2,
    "external_links": 0,
    "anchor_links": 0,
    "mailto_links": 0,
    "tel_links": 0,
    "other_links": 0,
    "nofollow_links": 0,
    "insecure_http_links": 0,
    "empty_anchor_text_links": 0,
    "broken_links_checked": 2,
    "broken_links_found": 0
  },
  "top_external_domains": [],
  "links": [
    {
      "text": "1",
      "href": "/links/3/1",
      "resolved_url": "https://httpbin.org/links/3/1",
      "category": "internal",
      "rel": [],
      "target": null,
      "is_nofollow": false,
      "is_https": true,
      "status_code": 200,
      "is_broken": false
    },
    {
      "text": "2",
      "href": "/links/3/2",
      "resolved_url": "https://httpbin.org/links/3/2",
      "category": "internal",
      "rel": [],
      "target": null,
      "is_nofollow": false,
      "is_https": true,
      "status_code": 200,
      "is_broken": false
    }
  ]
}
```

Field notes:

- `response_time_ms` is the time to fetch the target page, including redirects.
- `status_code` and `is_broken` are `null` unless the link was checked. A checked link that could not be reached has `status_code: null` and `is_broken: true`.
- `other_links` counts both `javascript:` links and other non-http schemes.
- `top_external_domains` lists up to 10 `{ "domain", "count" }` entries.

### `GET /api/analyze?url=<url>&check_status=<bool>`

Returns the same response as the `POST` endpoint. A URL without a scheme is treated as `https://`.

```bash
curl "https://link-analysis-fastapi.onrender.com/api/analyze?url=httpbin.org/links/3/0"
```

### `GET /health`

```json
{ "status": "healthy", "service": "link-analysis-api" }
```

### Errors

| Status | When                                                                                             |
| ------ | ------------------------------------------------------------------------------------------------ |
| `400`  | URL not allowed: non-http(s) scheme, credentials in the URL, unresolvable or non-public host      |
| `422`  | Request body failed validation (for example a malformed URL)                                     |
| `502`  | Target returned HTTP 4xx/5xx, was unreachable, exceeded 2 MiB, or redirected more than 5 times  |
| `504`  | Target did not respond in time                                                                   |

Errors use FastAPI's standard shape: `{"detail": "..."}`.

## How the score works

The score starts at **100**. Each issue type deducts points up to a cap, and the score never goes below 0.

| Check                                                            | Penalty    | Cap |
| ---------------------------------------------------------------- | ---------- | --- |
| No internal links                                                | 20         | 20  |
| Links with no anchor text, `aria-label` or `title`               | 2 per link | 15  |
| Internal or external links using `http://`                       | 3 per link | 15  |
| Broken links (4xx/5xx or unreachable; only with `check_status`)  | 8 per link | 25  |
| External `target="_blank"` links without `noopener`/`noreferrer` | 2 per link | 10  |

A page with no links at all gets a fixed score of **40**. Each triggered rule adds a recommendation to `seo_recommendations`.

## Security

The service fetches URLs supplied by users, and URLs found on those pages, so all outbound requests are treated as untrusted (`app/security.py`):

- **Scheme allowlist:** only `http` and `https`. URLs with embedded credentials are rejected.
- **SSRF protection:** the hostname is resolved and **every** returned address must be publicly routable. Loopback, private (RFC 1918), carrier-grade NAT, link-local (including the `169.254.169.254` cloud metadata endpoint), multicast, reserved and unspecified ranges are blocked for both IPv4 and IPv6. IPv4 addresses embedded in IPv6 (IPv4-mapped, 6to4, NAT64) are unwrapped and checked, and Teredo is blocked.
- **DNS-rebinding defence:** a custom `httpcore` network backend resolves and re-checks the host at connect time and connects to the vetted IP, so the DNS answer cannot change between validation and connection.
- **Redirects:** automatic redirects are disabled. Redirects are followed manually (at most 5 hops) and each hop is validated again.
- **TLS verification:** always on, using the `certifi` CA bundle. Proxy settings from the environment are ignored.
- **Resource limits:** 5 s connect and 10 s read timeouts, a 20 s overall deadline per page fetch (8 s per link check), a 2 MiB cap on page size, and at most 15 link checks per request.
- **XSS-safe dashboard:** page-derived data (anchor text, URLs, attributes) is rendered only with `textContent` and DOM APIs, never as HTML, and only `http(s)` URLs are made clickable (with `rel="noopener noreferrer"`).
- **Response headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.

Not included: authentication and rate limiting. Put the service behind a gateway that provides them before exposing it beyond a demo.

## Tech stack

- **Python 3.11+**, **FastAPI**, **Uvicorn**
- **HTTPX / httpcore** for async HTTP, with a custom guarded transport
- **BeautifulSoup 4** for HTML parsing
- **Pydantic v2** for request and response models
- **pytest** and **GitHub Actions** for tests and CI
- **Render** for hosting

## Local setup

```bash
git clone https://github.com/Sarika1205/link-analysis-fastapi.git
cd link-analysis-fastapi

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

Then open:

- Dashboard: http://127.0.0.1:8000/
- Swagger UI: http://127.0.0.1:8000/docs

No environment variables or external services are required.

## Tests

```bash
pytest
```

The suite covers:

- the SSRF guard: blocked address ranges, scheme and credential checks, hostnames resolving to private IPs, redirect re-validation, the hop limit, the size cap, the deadline and TLS settings
- link classification and every scoring rule
- end-to-end analysis against a mocked network
- the API's error handling

DNS and HTTP are mocked, except for a few tests that check `localhost` and numeric encodings of `127.0.0.1` are blocked through the system resolver. CI runs the suite on Python 3.11 and 3.12 for every push and pull request.

## Deployment

The service runs on [Render](https://render.com) as a Python web service, configured in `render.yaml`:

- Build: `pip install -r requirements.txt`
- Start: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Health check: `/health`
- Python version: `3.12.7` (from `.python-version`)

Pushes to `main` trigger an automatic redeploy.

## Project structure

```
.
├── app/
│   ├── main.py          # FastAPI app, routes, error mapping, security headers
│   ├── analyzer.py      # Link extraction, classification, health checks, scoring
│   ├── security.py      # SSRF guard, guarded transport, safe fetch with redirects
│   ├── models.py        # Pydantic request and response models
│   └── static/
│       └── index.html   # Browser dashboard
├── tests/
│   ├── conftest.py      # Fake DNS fixture
│   ├── test_security.py
│   ├── test_analyzer.py
│   └── test_api.py
├── .github/workflows/ci.yml
├── render.yaml
├── requirements.txt
└── requirements-dev.txt
```

## License

No license has been chosen for this repository yet, so default copyright applies. Open an issue if you would like to reuse the code.
