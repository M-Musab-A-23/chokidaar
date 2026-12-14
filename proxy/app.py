"""The reverse proxy: every request is checked by the signature rules and, if no
rule matches, by the classifier, then either refused with a plain-language reason (MODE=block) or forwarded to UPSTREAM_URL,
whose response is passed back unchanged. MODE=monitor forwards everything and
only records what it would have done. Bodies are passed through as they arrive;
only the inspected beginning of a request body is held. A WebSocket handshake
is checked the same way and then relayed (proxy/websocket.py).

Run with: uvicorn proxy.app:create_app --factory --no-proxy-headers
(without that flag uvicorn itself believes X-Forwarded-For from this machine).
"""
import asyncio
import logging
from contextlib import asynccontextmanager, suppress
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse, StreamingResponse
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from starlette.routing import request_response
from starlette.websockets import WebSocket

from ml import predict as ml_predict
from proxy.body import Body
from proxy.clientip import client_address
from proxy.config import Settings, from_env
from proxy.decisions import Decision, ensure_visible, record
from proxy.extract import MAX_INSPECTED_BODY, to_ml_request
from proxy.logstore import LogStore, body_hash
from proxy.ratelimit import RateLimiter
from proxy.reason import explain
from proxy.rules import RULES, first_match, rules_from
from proxy.websocket import refuse, relay, upstream_address

logger = logging.getLogger("chokidaar.proxy")

# Headers that describe one connection, not the message; they are never forwarded
# (RFC 9110, section 7.6.1). Host is rewritten by the client for the upstream.
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}
UPSTREAM_TIMEOUT = httpx.Timeout(30.0, connect=5.0)
WARM_UP_REQUEST = {"method": "GET", "path": "/", "query": "", "headers": {}, "body": ""}
CLASSIFIER_FAILED = "The classifier failed, so the request could not be checked."
RATE_LIMITED = "Too many requests from this address in one minute."
# Decision.action -> requests.decision in the log store. "error" is stored as
# what actually happened to the request: refused (block) or forwarded (allow).
STORED_DECISION = {"allowed": "allow", "blocked": "block", "flagged": "flagged",
                   "limited": "rate_limited"}


def _hop_by_hop(headers: list) -> set:
    names = set(HOP_BY_HOP)
    for name, value in headers:
        if name.lower() == b"connection":
            names.update(v.strip().lower() for v in value.decode("latin-1").split(","))
    return names


def _without(headers: list, drop: set) -> list:
    return [(k, v) for k, v in headers if k.decode("latin-1").lower() not in drop]


def _raw_path(request: Request) -> bytes:
    raw = request.scope.get("raw_path") or request.url.path.encode()
    return raw.split(b"?", 1)[0]


class _Relay(StreamingResponse):
    """The upstream response, passed on as it arrives."""

    def __init__(self, upstream_response: httpx.Response):
        # Raw bytes, so compressed bodies stay compressed and match their headers.
        super().__init__(upstream_response.aiter_raw(),
                         status_code=upstream_response.status_code)
        raw = upstream_response.headers.raw
        self.raw_headers = _without(raw, _hop_by_hop(raw))
        self._upstream = upstream_response

    async def __call__(self, scope, receive, send) -> None:
        # However this ends, including the visitor going away, the upstream
        # connection is released.
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._upstream.aclose()


def _upstream_client(transport: httpx.AsyncBaseTransport = None) -> httpx.AsyncClient:
    """One client serves every visitor, so it must hold nothing of its own: no
    cookies kept from the app's answers and no default headers."""
    no_cookies = CookieJar(DefaultCookiePolicy(allowed_domains=[]))
    client = httpx.AsyncClient(transport=transport, timeout=UPSTREAM_TIMEOUT,
                               follow_redirects=False, cookies=no_cookies)
    client.headers.clear()
    return client


async def _forward(client: httpx.AsyncClient, upstream: str, request: Request,
                   body: Body) -> Response:
    url = upstream + _raw_path(request).decode("latin-1")
    query = request.scope.get("query_string", b"")
    if query:
        url += "?" + query.decode("latin-1")
    drop = _hop_by_hop(request.headers.raw) | {"host"}
    # A body that is all here is sent with its own length. One still arriving
    # keeps the declared length, unless it came chunked, which outranks it.
    if body.complete or "transfer-encoding" in request.headers:
        drop.add("content-length")
    headers = _without(request.headers.raw, drop)
    upstream_request = client.build_request(
        request.method, url, headers=headers,
        content=body.head if body.complete else body.chunks())
    try:
        upstream_response = await client.send(upstream_request, stream=True)
    except httpx.TimeoutException:
        return PlainTextResponse("The protected site took too long to respond.", status_code=504)
    except httpx.TransportError:
        return PlainTextResponse("The protected site could not be reached.", status_code=502)
    return _Relay(upstream_response)


def _blocked(reason: str) -> Response:
    # text/plain plus nosniff: the reason quotes parts of the request and must
    # never be rendered as HTML.
    return PlainTextResponse(
        reason, status_code=403, headers={"x-content-type-options": "nosniff"}
    )


def _check(predictor, settings: Settings, ml_request: dict, rules: list = None):
    """Returns (decision, response to send instead of forwarding, or None).
    `rules` defaults to the built-in rules."""
    base = dict(method=ml_request["method"], path=ml_request["path"],
                query=ml_request["query"], mode=settings.mode)
    hit = first_match(ml_request, rules)
    if hit is not None:
        # A known attack signature: decided here, the classifier is not asked.
        fields = dict(base, label="malicious", score=1.0, reason=hit.reason, rule=hit.rule_id)
        if settings.mode == "block":
            return Decision(**fields, action="blocked"), _blocked(hit.reason)
        return Decision(**fields, action="flagged"), None
    try:
        result = predictor(ml_request)
    except Exception:
        logger.exception("classifier failed on %s %s", base["method"], base["path"])
        decision = Decision(**base, action="error", reason=CLASSIFIER_FAILED)
        if settings.mode == "block":
            return decision, PlainTextResponse(
                "This request could not be checked, so it was not let through. "
                "Please try again later.", status_code=503,
            )
        return decision, None
    label, score = result["label"], float(result["score"])
    if label != "malicious":
        return Decision(**base, action="allowed", label=label, score=score), None
    top_features = result.get("top_features") or []
    if settings.mode == "block":
        reason = explain(top_features)
        return Decision(**base, action="blocked", label=label, score=score, reason=reason), \
            _blocked(reason)
    reason = explain(top_features, flagged=True)
    return Decision(**base, action="flagged", label=label, score=score, reason=reason), None


async def _store(store: LogStore, decision: Decision, address: str, digest: str,
                 refused: bool):
    """Write the request to the log store and return the row's id, or None.
    Never raises: a broken log must not turn into a broken request."""
    if decision.action == "error":
        stored = "block" if refused else "allow"
    else:
        stored = STORED_DECISION[decision.action]
    try:
        return await run_in_threadpool(
            store.add_request, method=decision.method, path=decision.path,
            query=decision.query, digest=digest, decision=stored,
            ip=address or None,
            rule_id=decision.rule or None,
            ml_score=None if decision.action == "error" else decision.score,
            reason=decision.reason,
        )
    except Exception:
        logger.exception("could not write %s %s to the request log",
                         decision.method, decision.path)
        return None


async def _finish_hash(store: LogStore, row: int, body: Body) -> None:
    """Read what the upstream did not take and store the hash. A visitor who
    stops sending leaves it empty. Never raises."""
    try:
        await body.drain()
        if row is not None:
            await run_in_threadpool(store.set_body_hash, row, body.sha256())
    except ClientDisconnect:
        pass
    except Exception:
        logger.exception("could not store the body hash of request %s", row)


def _over_limit(settings: Settings, ml_request: dict):
    """Like _check, for a request over the rate limit: it is not inspected."""
    base = dict(method=ml_request["method"], path=ml_request["path"],
                query=ml_request["query"], mode=settings.mode, score=None,
                reason=RATE_LIMITED)
    if settings.mode == "block":
        return Decision(**base, action="limited"), PlainTextResponse(
            RATE_LIMITED, status_code=429,
            headers={"retry-after": "60", "x-content-type-options": "nosniff"})
    return Decision(**base, action="flagged"), None


class _CustomRules:
    """The built-in rules followed by the approved proposals. `current` is
    replaced as a whole, never changed in place, because worker threads may be
    going through it."""

    def __init__(self, store: LogStore):
        self.store = store
        self.current = list(RULES)
        self._approved = []

    def reload(self) -> None:
        """Pick up approvals made since the last call. If the log cannot be read
        the rules loaded before stay in force."""
        try:
            approved = self.store.proposals("approved")
        except Exception:
            logger.exception("could not read approved rule proposals; keeping the current rules")
            return
        if approved == self._approved:
            return
        custom = rules_from(approved)
        self.current = list(RULES) + custom
        self._approved = approved
        logger.info("loaded %d approved custom rule(s)", len(custom))

    async def watch(self, seconds: float) -> None:
        while True:
            await asyncio.sleep(seconds)
            await run_in_threadpool(self.reload)


def create_app(settings: Settings = None, transport: httpx.AsyncBaseTransport = None,
               predictor=None, recorder=None, store: LogStore = None) -> FastAPI:
    """`predictor` defaults to ml.predict.predict, `recorder` to
    proxy.decisions.record and `store` to a LogStore at LOG_DB; all can be
    swapped out in tests."""
    settings = settings or from_env()
    store = store or LogStore()
    if recorder is None:
        recorder = record
        ensure_visible()
    client = _upstream_client(transport)
    # Built-in rules first, then the approved proposals.
    rules = _CustomRules(store)
    limiter = RateLimiter(settings.rate_limit) if settings.rate_limit else None

    @asynccontextmanager
    async def lifespan(_app):
        await run_in_threadpool(rules.reload)
        if predictor is None:
            # Load (or train) the model before the first request, not during it.
            # predict() loads it only if it is not loaded already.
            await run_in_threadpool(ml_predict.predict, WARM_UP_REQUEST)
        watcher = None
        if settings.rule_reload_seconds:
            watcher = asyncio.create_task(rules.watch(settings.rule_reload_seconds))
        yield
        if watcher:
            watcher.cancel()
            with suppress(asyncio.CancelledError):
                await watcher
        await client.aclose()

    # No docs or schema routes: every path belongs to the protected app.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings

    async def inspect(connection, ml_request: dict) -> tuple:
        """(client address, decision, response to send instead of forwarding)."""
        address = client_address(connection.client.host if connection.client else "",
                                 connection.headers.getlist("x-forwarded-for"),
                                 settings.trusted_proxies)
        if limiter is not None and not limiter.allow(address):
            return (address, *_over_limit(settings, ml_request))
        # Rules and classifier are CPU-bound and synchronous; keep them off the event loop.
        decision, refusal = await run_in_threadpool(
            _check, predictor or ml_predict.predict, settings, ml_request, rules.current
        )
        return address, decision, refusal

    async def proxy(request: Request) -> Response:
        body = Body(request.stream())
        await body.read_head(MAX_INSPECTED_BODY)
        ml_request = to_ml_request(request.method, _raw_path(request),
                                   request.scope.get("query_string", b""),
                                   request.headers.raw, body.head)
        address, decision, refusal = await inspect(request, ml_request)
        recorder(decision)
        if refusal is not None:
            # A refused body is read to the end so the log has its hash.
            with suppress(ClientDisconnect):
                await body.drain()
        row = await _store(store, decision, address, body.sha256(), refused=refusal is not None)
        if refusal is not None:
            return refusal
        # Stored before forwarding, so a long upload is in the log while it runs.
        pending = not body.complete
        try:
            response = await _forward(client, settings.upstream_url, request, body)
        except ClientDisconnect:
            return Response(status_code=400)
        if pending:
            await _finish_hash(store, row, body)
        return response

    async def proxy_websocket(websocket: WebSocket) -> None:
        raw_path, query = _raw_path(websocket), websocket.scope.get("query_string", b"")
        headers = websocket.headers.raw
        ml_request = to_ml_request("GET", raw_path, query, headers, b"")
        address, decision, refusal = await inspect(websocket, ml_request)
        recorder(decision)
        await _store(store, decision, address, body_hash(b""), refused=refusal is not None)
        if refusal is not None:
            return await refuse(websocket, refusal)
        await relay(websocket, upstream_address(settings.upstream_url, raw_path, query),
                    headers, _hop_by_hop(headers))

    http_app = request_response(proxy)

    async def gateway(scope, receive, send) -> None:
        if scope["type"] == "websocket":
            await proxy_websocket(WebSocket(scope, receive, send))
        else:
            await http_app(scope, receive, send)

    # Mounted as a plain ASGI app so it receives every path and every HTTP method
    # (a normal route would answer 405 to methods it does not list, e.g. PROPFIND).
    app.mount("", gateway)
    return app
