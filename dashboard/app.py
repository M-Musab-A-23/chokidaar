"""The admin dashboard: a separate FastAPI app that reads the proxy's request
log (LOG_DB) and lets an admin review rule proposals.

Every /api route needs `Authorization: Bearer <ADMIN_TOKEN>`; the app refuses
to start without ADMIN_TOKEN. Values from the log are attacker-controlled, so
the API returns them as plain JSON data and the page only ever renders them as
text.
"""
import csv
import hmac
import io
import mimetypes
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from proxy.logstore import REQUEST_COLUMNS, LogStore
from proxy.rules import RULES
from proxy.suggest import OllamaClient, SuggestError, preview, run as run_suggestions


def token_from_env(environ=None) -> str:
    environ = os.environ if environ is None else environ
    token = environ.get("ADMIN_TOKEN", "").strip()
    if not token:
        raise RuntimeError("ADMIN_TOKEN is not set; the dashboard will not start without it")
    return token


TIMELINE_HOURS = 24
# Not every system knows the type of a web font.
mimetypes.add_type("font/woff2", ".woff2")
CSV_ROW_LIMIT = 10000
CSV_COLUMNS = [c.strip() for c in REQUEST_COLUMNS.split(",") if c.strip() != "body_hash"]
# A spreadsheet runs a cell starting with one of these as a formula.
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
Decision = Literal["allow", "block", "flagged", "rate_limited"]
STATIC_DIR = Path(__file__).parent / "static"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _csv_cell(value):
    if isinstance(value, str) and value.startswith(FORMULA_STARTS):
        return "'" + value
    return value


def model_client_from_env(environ=None):
    """The client for rule suggestions, or None when SUGGEST_URL is not set."""
    environ = os.environ if environ is None else environ
    if not environ.get("SUGGEST_URL", "").strip():
        return None
    return OllamaClient(environ=environ)


def create_app(store: LogStore = None, token: str = None, clock=_utcnow,
               model_client=None) -> FastAPI:
    """`store` defaults to a LogStore at LOG_DB, `token` to ADMIN_TOKEN and
    `model_client` to the server at SUGGEST_URL, if set; `clock` (returning an
    aware datetime) can be swapped out in tests."""
    token = token if token is not None else token_from_env()
    if not token.strip():
        raise RuntimeError("ADMIN_TOKEN is empty; the dashboard will not start without it")
    expected = token.encode()
    store = store or LogStore()
    model_client = model_client or model_client_from_env()
    generating = threading.Lock()

    def require_token(authorization: str = Header(default="")):
        scheme, _, given = authorization.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(given.strip().encode(), expected):
            raise HTTPException(401, "missing or wrong admin token",
                                headers={"WWW-Authenticate": "Bearer"})

    app = FastAPI(title="Chokidaar dashboard", docs_url=None, redoc_url=None, openapi_url=None)
    api = Depends(require_token)

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self';"
            " connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    # The page and its assets hold no data, so they need no token; the page
    # asks for it and sends it with every API call.
    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/api/summary", dependencies=[api])
    def summary():
        counts = store.counts()
        total = sum(counts.values())
        return {"counts": counts, "total": total,
                "blocked_share": counts["block"] / total if total else 0.0}

    @app.get("/api/requests", dependencies=[api])
    def requests(limit: int = Query(50, ge=1, le=500),
                 decision: Optional[Decision] = None,
                 ip: Optional[str] = Query(None, max_length=64),
                 q: Optional[str] = Query(None, max_length=200),
                 before: Optional[int] = Query(None, ge=1, le=2**62)):
        return store.recent(limit, decision=decision, ip=ip or None,
                            search=q or None, before_id=before)

    @app.get("/api/requests.csv", dependencies=[api])
    def requests_csv(decision: Optional[Decision] = None,
                     ip: Optional[str] = Query(None, max_length=64),
                     q: Optional[str] = Query(None, max_length=200)):
        """The rows matching the filters, newest first, at most CSV_ROW_LIMIT."""
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(CSV_COLUMNS)
        for row in store.recent(CSV_ROW_LIMIT, decision=decision, ip=ip or None,
                                search=q or None):
            writer.writerow([_csv_cell(row[c]) for c in CSV_COLUMNS])
        return Response(out.getvalue(), media_type="text/csv; charset=utf-8", headers={
            "Content-Disposition": 'attachment; filename="chokidaar-requests.csv"'})

    @app.get("/api/risk/ips", dependencies=[api])
    def risk_ips(limit: int = Query(25, ge=1, le=500),
                 ip: Optional[str] = Query(None, max_length=64)):
        return store.risk("ip", limit, ip=ip or None, now=clock())

    @app.get("/api/risk/endpoints", dependencies=[api])
    def risk_endpoints(limit: int = Query(25, ge=1, le=500)):
        return store.risk("endpoint", limit, now=clock())

    @app.get("/api/rules", dependencies=[api])
    def rules():
        """Every signature rule: built in, then approved suggestions."""
        built_in = [{"id": r.id, "attack_type": r.attack_type, "pattern": r.regex,
                     "description": r.description} for r in RULES]
        custom = [{"id": f"custom-{p['id']}", "attack_type": p["attack_type"],
                   "pattern": p["pattern"], "description": p["rationale"]}
                  for p in store.proposals("approved")]
        return built_in + custom

    @app.get("/api/config", dependencies=[api])
    def config():
        return {"suggest_enabled": model_client is not None}

    @app.get("/api/top-ips", dependencies=[api])
    def top_ips(limit: int = Query(10, ge=1, le=100)):
        return [{"ip": ip, "blocks": blocks} for ip, blocks in store.top_blocked_ips(limit)]

    @app.get("/api/timeline", dependencies=[api])
    def timeline():
        """Requests and blocks per UTC hour for the last 24 hours, the current
        hour last; hours without requests are included at 0."""
        current = clock().astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
        start = current - timedelta(hours=TIMELINE_HOURS - 1)
        counts = store.hourly(start)
        hours = []
        for i in range(TIMELINE_HOURS):
            hour = start + timedelta(hours=i)
            requests_, blocks = counts.get(hour.strftime("%Y-%m-%dT%H"), (0, 0))
            hours.append({"hour": hour.strftime("%Y-%m-%dT%H:00:00Z"),
                          "requests": requests_, "blocks": blocks})
        return hours

    @app.get("/api/suggestions", dependencies=[api])
    def suggestions(status: Optional[Literal["pending", "approved", "rejected"]] = None):
        return store.proposals(status)

    def find(proposal_id: int) -> dict:
        for row in store.proposals():
            if row["id"] == proposal_id:
                return row
        raise HTTPException(404, f"no rule proposal with id {proposal_id}")

    def set_status(proposal_id: int, change) -> dict:
        find(proposal_id)
        change(proposal_id)
        return find(proposal_id)

    @app.post("/api/suggestions/run", dependencies=[api])
    def generate(dry_run: bool = True):
        """Run the rule suggestion job; with dry_run nothing is saved."""
        if model_client is None:
            raise HTTPException(404, "no model server is configured (SUGGEST_URL)")
        if not generating.acquire(blocking=False):
            raise HTTPException(409, "another run is in progress")
        try:
            summary = run_suggestions(store, model_client, dry_run=dry_run)
        except SuggestError as exc:
            raise HTTPException(502, str(exc))
        finally:
            generating.release()
        return {"dry_run": dry_run, "rows": summary.rows, "groups": summary.groups,
                "saved": [dict(p, id=new_id) for new_id, p in summary.saved],
                "duplicates": len(summary.duplicates),
                "rejected": [{"pattern": str(p.get("pattern") if isinstance(p, dict) else p),
                              "reason": why} for p, why in summary.rejected]}

    @app.get("/api/suggestions/{proposal_id}/preview", dependencies=[api])
    def preview_suggestion(proposal_id: int):
        proposal = find(proposal_id)
        try:
            return preview(store, proposal)
        except (ValueError, SuggestError) as exc:
            raise HTTPException(422, str(exc))

    @app.post("/api/suggestions/{proposal_id}/approve", dependencies=[api])
    def approve(proposal_id: int):
        """A running proxy picks the rule up within a few seconds."""
        return set_status(proposal_id, store.approve)

    @app.post("/api/suggestions/{proposal_id}/reject", dependencies=[api])
    def reject(proposal_id: int):
        return set_status(proposal_id, store.reject)

    @app.post("/api/suggestions/{proposal_id}/reset", dependencies=[api])
    def reset(proposal_id: int):
        """Back to pending: the undo for a rejection."""
        return set_status(proposal_id, store.reset)

    return app
