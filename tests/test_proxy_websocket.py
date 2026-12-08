"""WebSockets through the proxy, with a real server on each side."""
import asyncio
from contextlib import asynccontextmanager

import pytest
import uvicorn
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed, InvalidStatus

from proxy.app import create_app
from proxy.config import Settings
from proxy.logstore import LogStore
from proxy.websocket import upstream_address
from tests.proxy_fakes import benign, malicious

pytestmark = pytest.mark.anyio

SEEN = []


async def upstream_app(websocket):
    """Echoes. "bye" makes it close; it notes the handshake and how it ended."""
    seen = {"path": websocket.request.path, "headers": websocket.request.headers}
    SEEN.append(seen)
    try:
        async for message in websocket:
            if message == "bye":
                await websocket.close(4001, "done")
                break
            await websocket.send(message)
    except ConnectionClosed:
        pass
    seen["closed"] = (websocket.close_code, websocket.close_reason)


def answer(connection, request):
    if request.path == "/private":
        return connection.respond(401, "sign in first\n")
    if request.path == "/moved":
        response = connection.respond(302, "")
        response.headers["Location"] = "http://127.0.0.1:1/elsewhere"
        return response
    return None


@asynccontextmanager
async def running(tmp_path, predictor=benign, upstream_url=None, **settings):
    """Yields (ws:// address of a running proxy, its log store)."""
    SEEN.clear()
    store = LogStore(str(tmp_path / "log.db"))
    async with serve(upstream_app, "127.0.0.1", 0, process_request=answer,
                     select_subprotocol=lambda _c, offered: "chat" if "chat" in offered else None
                     ) as upstream:
        port = upstream.sockets[0].getsockname()[1]
        app = create_app(Settings(upstream_url=upstream_url or f"http://127.0.0.1:{port}",
                                  **settings),
                         predictor=predictor, recorder=lambda _d: None, store=store)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0,
                                               log_level="critical", proxy_headers=False))
        task = asyncio.create_task(server.serve())
        while not server.started:
            await asyncio.sleep(0.01)
        try:
            yield f"ws://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}", store
        finally:
            server.should_exit = True
            await task


async def wait_for_close():
    for _ in range(500):
        if SEEN and "closed" in SEEN[0]:
            return SEEN[0]["closed"]
        await asyncio.sleep(0.01)
    raise AssertionError("the upstream connection stayed open")


def test_the_upstream_address_keeps_path_and_query():
    assert upstream_address("http://app:3000", b"/a%20b", b"x=1") == "ws://app:3000/a%20b?x=1"
    assert upstream_address("https://app/base", b"/s", b"") == "wss://app/base/s"


async def test_messages_go_both_ways_and_the_handshake_is_logged(tmp_path):
    async with running(tmp_path) as (address, store):
        async with connect(f"{address}/chat?room=1", subprotocols=["chat"],
                           additional_headers={"Cookie": "session=abc"}, proxy=None) as ws:
            await ws.send("hello")
            assert await ws.recv() == "hello"
            await ws.send(b"\x00\x01")
            assert await ws.recv() == b"\x00\x01"
            assert ws.subprotocol == "chat"
        await wait_for_close()
        assert SEEN[0]["path"] == "/chat?room=1"
        assert SEEN[0]["headers"]["Cookie"] == "session=abc"
        row = store.recent()[0]
        assert (row["method"], row["path"], row["query"], row["decision"]) == (
            "GET", "/chat", "room=1", "allow")


async def test_the_visitors_close_reaches_the_app(tmp_path):
    async with running(tmp_path) as (address, _):
        async with connect(address, proxy=None) as ws:
            await ws.close(4000, "leaving")
        assert await wait_for_close() == (4000, "leaving")


async def test_the_apps_close_reaches_the_visitor(tmp_path):
    async with running(tmp_path) as (address, _):
        async with connect(address, proxy=None) as ws:
            await ws.send("bye")
            with pytest.raises(ConnectionClosed):
                await ws.recv()
            assert (ws.close_code, ws.close_reason) == (4001, "done")


async def test_a_malicious_handshake_gets_the_usual_block_and_never_reaches_the_app(tmp_path):
    async with running(tmp_path, predictor=malicious) as (address, store):
        with pytest.raises(InvalidStatus) as refused:
            async with connect(address, proxy=None):
                pass
        response = refused.value.response
        assert response.status_code == 403
        assert response.headers["content-type"].startswith("text/plain")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert not SEEN and store.recent()[0]["decision"] == "block"


async def test_the_rate_limit_applies_to_handshakes(tmp_path):
    async with running(tmp_path, rate_limit=1) as (address, _):
        async with connect(address, proxy=None):
            pass
        with pytest.raises(InvalidStatus) as refused:
            async with connect(address, proxy=None):
                pass
        assert refused.value.response.status_code == 429


@pytest.mark.parametrize("path, status", [("/private", 401), ("/moved", 302)])
async def test_the_apps_refusal_or_redirect_is_passed_back(tmp_path, path, status):
    async with running(tmp_path) as (address, _):
        with pytest.raises(InvalidStatus) as refused:
            # process_redirect: keep this test client from following it either.
            class Direct(connect):
                def process_redirect(self, exc):
                    return exc

            async with Direct(address + path, proxy=None):
                pass
        assert refused.value.response.status_code == status


async def test_an_unreachable_app_gives_502(tmp_path):
    async with running(tmp_path, upstream_url="http://127.0.0.1:1") as (address, _):
        with pytest.raises(InvalidStatus) as refused:
            async with connect(address, proxy=None):
                pass
        assert refused.value.response.status_code == 502
