"""Bodies go through the proxy as they arrive instead of being collected first."""
import asyncio
import hashlib

import httpx
import pytest

from proxy.app import create_app
from proxy.body import Body
from proxy.config import Settings
from proxy.extract import MAX_INSPECTED_BODY
from proxy.logstore import LogStore
from tests.proxy_fakes import UPSTREAM, benign, malicious

pytestmark = pytest.mark.anyio

PIECE = b"x" * 40_000
PIECES = [PIECE] * 5
WHOLE = b"".join(PIECES)


async def _pieces(pieces):
    for piece in pieces:
        yield piece


async def test_a_short_body_is_complete_after_the_head():
    body = Body(_pieces([b"ab", b"cd", b""]))
    await body.read_head(MAX_INSPECTED_BODY)
    assert body.complete and body.head == b"abcd"
    assert body.sha256() == hashlib.sha256(b"abcd").hexdigest()


async def test_a_long_body_keeps_only_its_beginning():
    body = Body(_pieces(PIECES))
    await body.read_head(MAX_INSPECTED_BODY)
    assert not body.complete and body.sha256() == ""
    assert MAX_INSPECTED_BODY < len(body.head) < len(WHOLE)
    assert b"".join([chunk async for chunk in body.chunks()]) == WHOLE
    assert body.sha256() == hashlib.sha256(WHOLE).hexdigest()


class Upstream(httpx.AsyncBaseTransport):
    """Notes what arrives and answers with `reply`."""

    def __init__(self, reply=None, read: bool = True):
        # A stream, as from a real connection: not read yet.
        self.reply = reply or (lambda: httpx.Response(200, stream=httpx.ByteStream(b"ok")))
        self.read = read
        self.headers = None
        self.chunks = []

    async def handle_async_request(self, request):
        self.headers = request.headers
        if self.read:
            async for chunk in request.stream:
                self.chunks.append(chunk)
        return self.reply()


async def call(app, pieces=(), headers=(), on_send=None, method="POST"):
    """Run one request through the app, handing the body over piece by piece.
    Returns the messages the app sent."""
    waiting = list(pieces) or [b""]
    sent = []

    async def receive():
        if waiting:
            piece = waiting.pop(0)
            return {"type": "http.request", "body": piece, "more_body": bool(waiting)}
        await asyncio.Event().wait()

    async def send(message):
        sent.append(message)
        if on_send:
            on_send(message)

    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
             "http_version": "1.1", "method": method, "scheme": "http", "path": "/up",
             "raw_path": b"/up", "root_path": "", "query_string": b"",
             "headers": [(k.encode(), v.encode()) for k, v in headers],
             "client": ("127.0.0.1", 5000), "server": ("proxy.test", 80)}
    await asyncio.wait_for(app(scope, receive, send), 10)
    return sent


def proxy_app(upstream, tmp_path, predictor=benign):
    store = LogStore(str(tmp_path / "log.db"))
    app = create_app(Settings(upstream_url=UPSTREAM), transport=upstream, predictor=predictor,
                     recorder=lambda _decision: None, store=store)
    return app, store


def length(data: bytes):
    return ("content-length", str(len(data)))


async def test_a_large_upload_is_passed_on_in_pieces_with_its_length(tmp_path):
    upstream = Upstream()
    app, store = proxy_app(upstream, tmp_path)
    await call(app, PIECES, [length(WHOLE)])
    assert b"".join(upstream.chunks) == WHOLE and len(upstream.chunks) > 1
    assert upstream.headers["content-length"] == str(len(WHOLE))
    assert store.recent()[0]["body_hash"] == hashlib.sha256(WHOLE).hexdigest()


async def test_a_chunked_upload_does_not_keep_a_declared_length(tmp_path):
    upstream = Upstream()
    app, _ = proxy_app(upstream, tmp_path)
    await call(app, PIECES, [("transfer-encoding", "chunked"), ("content-length", "3")])
    assert upstream.headers.get("content-length") is None
    assert b"".join(upstream.chunks) == WHOLE


async def test_the_hash_is_stored_even_if_the_app_does_not_read_the_upload(tmp_path):
    app, store = proxy_app(Upstream(read=False), tmp_path)
    await call(app, PIECES, [length(WHOLE)])
    assert store.recent()[0]["body_hash"] == hashlib.sha256(WHOLE).hexdigest()


async def test_a_blocked_upload_is_not_forwarded_and_is_hashed_whole(tmp_path):
    upstream = Upstream()
    app, store = proxy_app(upstream, tmp_path, predictor=malicious)
    sent = await call(app, PIECES, [length(WHOLE)])
    assert sent[0]["status"] == 403 and upstream.headers is None
    assert store.recent()[0]["body_hash"] == hashlib.sha256(WHOLE).hexdigest()


async def test_only_the_beginning_of_a_large_body_is_inspected(tmp_path):
    seen = []

    def predictor(request):
        seen.append(len(request["body"]))
        return benign(request)

    app, _ = proxy_app(Upstream(), tmp_path, predictor=predictor)
    await call(app, PIECES, [length(WHOLE)])
    assert seen == [MAX_INSPECTED_BODY]


class Download(httpx.AsyncByteStream):
    """Sends its second piece only after the first reached the visitor, so a
    proxy that collects the response first would never get it."""

    def __init__(self):
        self.first_delivered = asyncio.Event()
        self.closed = False

    async def __aiter__(self):
        yield b"first"
        await self.first_delivered.wait()
        yield b"second"

    async def aclose(self):
        self.closed = True


async def test_a_response_is_passed_on_before_it_is_finished(tmp_path):
    download = Download()
    app, _ = proxy_app(Upstream(lambda: httpx.Response(200, stream=download)), tmp_path)

    def on_send(message):
        if message.get("body") == b"first":
            download.first_delivered.set()

    sent = await call(app, on_send=on_send, method="GET")
    assert b"".join(m.get("body", b"") for m in sent) == b"firstsecond"
    assert download.closed
    # No length was given, so none is made up.
    assert b"content-length" not in dict(sent[0]["headers"])


async def test_the_upstream_connection_is_released_when_the_visitor_goes_away(tmp_path):
    download = Download()
    app, _ = proxy_app(Upstream(lambda: httpx.Response(200, stream=download)), tmp_path)

    def on_send(message):
        if message.get("body"):
            raise OSError("visitor went away")

    with pytest.raises(Exception):
        await call(app, on_send=on_send, method="GET")
    assert download.closed
