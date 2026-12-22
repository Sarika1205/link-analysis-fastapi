"""FastAPI application: JSON API plus a small browser dashboard."""

from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

from app.analyzer import TargetHTTPError, analyze_url
from app.models import LinkAnalysisRequest, LinkAnalysisResponse
from app.security import ResponseTooLargeError, TooManyRedirectsError, UnsafeURLError

DASHBOARD_HTML = (Path(__file__).parent / "static" / "index.html").read_text(encoding="utf-8")

app = FastAPI(
    title="Link Analysis API",
    description=(
        "Asynchronous service that extracts, classifies and audits the hyperlinks "
        "of a webpage and computes a heuristic SEO link-health score."
    ),
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def home() -> str:
    """Browser dashboard for running analyses interactively."""
    return DASHBOARD_HTML


@app.get("/health", tags=["System"])
async def health_check() -> dict[str, str]:
    """Service health check endpoint."""
    return {"status": "healthy", "service": "link-analysis-api"}


async def _run_analysis(url: str, check_status: bool) -> LinkAnalysisResponse:
    """Run an analysis and translate failures into HTTP errors."""
    try:
        return await analyze_url(url, check_status=check_status)
    except UnsafeURLError as exc:
        raise HTTPException(status_code=400, detail=f"URL not allowed: {exc}") from exc
    except TargetHTTPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ResponseTooLargeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except TooManyRedirectsError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="Timed out fetching the target URL") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502, detail=f"Unable to reach target URL ({type(exc).__name__})"
        ) from exc


@app.post("/api/analyze", response_model=LinkAnalysisResponse, tags=["Link Analysis"])
async def analyze_links_post(payload: LinkAnalysisRequest) -> LinkAnalysisResponse:
    """Analyze all hyperlinks on a target URL (JSON body)."""
    return await _run_analysis(str(payload.url), payload.check_status)


@app.get("/api/analyze", response_model=LinkAnalysisResponse, tags=["Link Analysis"])
async def analyze_links_get(
    url: str = Query(..., description="Target webpage URL (e.g. https://example.com)"),
    check_status: bool = Query(False, description="Verify HTTP reachability of extracted links"),
) -> LinkAnalysisResponse:
    """Analyze all hyperlinks on a target URL (query parameters).

    A URL without a scheme is treated as ``https://``.
    """
    if "://" not in url:
        url = f"https://{url}"
    return await _run_analysis(url, check_status)
