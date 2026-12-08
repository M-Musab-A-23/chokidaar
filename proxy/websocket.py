"""Pass a WebSocket through to the protected app.

The handshake is an HTTP request and is checked like one before relay() runs.
The messages sent over the connection afterwards are not inspected."""
import asyncio
from urllib.parse import urlsplit

from fastapi import Response
from fastapi.responses import PlainTextResponse
from starlette.websockets import WebSocket, WebSocketDisconnect
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus, WebSocketException

# The largest message accepted from the app; uvicorn's limit for the visitor.
MAX_MESSAGE = 16 * 1024 * 1024
# Part of one connection's handshake: each side of the proxy makes its own.
HANDSHAKE = {"sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions",
             "sec-websocket-protocol", "sec-websocket-accept", "content-length"}


class _Connect(connect):
    def process_redirect(self, exc):
        # Never followed: as for HTTP, the visitor gets the redirect itself.
        return exc


def upstream_address(base: str, raw_path: bytes, query: bytes) -> str:
    parts = urlsplit(base)
    scheme = "wss" if parts.scheme.lower() == "https" else "ws"
    url = f"{scheme}://{parts.netloc}{parts.path}{raw_path.decode('latin-1')}"
    return f"{url}?{query.decode('latin-1')}" if query else url


def _sendable(code) -> int:
    """A close code that may be put on the wire: 1005, 1006 and 1015 only
    describe how a connection ended."""
    if code in (None, 1005):
        return 1000
    return 1011 if code in (1006, 1015) else code


async def refuse(websocket: WebSocket, response: Response) -> None:
    """Answer the handshake with an ordinary HTTP response."""
    if "websocket.http.response" in websocket.scope.get("extensions", {}):
        await websocket.send_denial_response(response)
    else:
        await websocket.close(code=1008)


def _upstream_refusal(exc: InvalidStatus, drop: set) -> Response:
    answer = exc.response
    response = Response(content=bytes(answer.body or b""), status_code=answer.status_code)
    response.raw_headers = [
        (name.lower().encode("latin-1"), value.encode("latin-1"))
        for name, value in answer.headers.raw_items()
        if name.lower() not in drop | {"content-length"}
    ] + [(b"content-length", str(len(answer.body or b"")).encode())]
    return response


async def _from_visitor(websocket: WebSocket, upstream):
    """Returns the visitor's (close code, reason) when they close."""
    while True:
        message = await websocket.receive()
        if message["type"] == "websocket.disconnect":
            return message.get("code"), message.get("reason") or ""
        text = message.get("text")
        await upstream.send(text if text is not None else message.get("bytes", b""))


async def _from_app(websocket: WebSocket, upstream) -> None:
    async for data in upstream:
        if isinstance(data, str):
            await websocket.send_text(data)
        else:
            await websocket.send_bytes(data)


async def relay(websocket: WebSocket, url: str, headers: list, drop: set) -> None:
    """Open the same WebSocket on the app and copy messages both ways until one
    side closes. `headers` are the visitor's, as (name, value) byte pairs, and
    `drop` the names that belong to one connection only."""
    forwarded = [
        (name.decode("latin-1"), value.decode("latin-1")) for name, value in headers
        if name.decode("latin-1").lower() not in drop | HANDSHAKE | {"host"}
    ]
    try:
        upstream = await _Connect(
            url, additional_headers=forwarded, user_agent_header=None, proxy=None,
            subprotocols=websocket.scope.get("subprotocols") or None,
            compression=None, max_size=MAX_MESSAGE, open_timeout=10,
        )
    except InvalidStatus as exc:
        return await refuse(websocket, _upstream_refusal(exc, drop))
    except TimeoutError:
        return await refuse(websocket, PlainTextResponse(
            "The protected site took too long to respond.", status_code=504))
    except (OSError, ValueError, WebSocketException):
        return await refuse(websocket, PlainTextResponse(
            "The protected site could not be reached.", status_code=502))

    try:
        await websocket.accept(
            subprotocol=upstream.subprotocol,
            headers=[(b"set-cookie", value.encode("latin-1"))
                     for value in upstream.response.headers.get_all("set-cookie")])
        visitor = asyncio.create_task(_from_visitor(websocket, upstream))
        app = asyncio.create_task(_from_app(websocket, upstream))
        done, pending = await asyncio.wait({visitor, app}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        error = next((t.exception() for t in done if t.exception()), None)
        if error and not isinstance(error, (ConnectionClosed, WebSocketDisconnect, OSError)):
            raise error
        if visitor in done and not visitor.exception():
            code, reason = visitor.result()
            await upstream.close(_sendable(code), reason)
        elif upstream.close_code is not None:
            try:
                await websocket.close(_sendable(upstream.close_code), upstream.close_reason)
            except (WebSocketDisconnect, RuntimeError, OSError):
                pass  # The visitor has gone already.
    finally:
        await upstream.close()
