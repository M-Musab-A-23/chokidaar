"""Send the payloads in payloads.json to a running server, byte for byte.

http.client is used on purpose: a friendlier client would tidy `../` out of a
path or cut it at `#`, and the proxy would then never see the attack."""
import http.client
import os
import ssl
from urllib.parse import quote, urlsplit

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
# Printable ASCII goes out as written, except space and `#`, which cannot be
# part of a request target. Spaces, control characters and non-ASCII are encoded.
AS_WRITTEN = "".join(chr(c) for c in range(33, 127) if chr(c) != "#")
# What an ordinary visitor sends. The classifier reads the User-Agent, so a
# made-up one would change the results.
CLIENT_HEADERS = {"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                                "(KHTML, like Gecko) Chrome/126.0 Safari/537.36",
                  "accept": "*/*"}


def local_address(url: str) -> tuple:
    """(host, port) of an http:// or https:// URL on this machine. Attack
    payloads are never sent anywhere else."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.hostname not in LOCAL_HOSTS:
        raise ValueError(f"live tests only send to this machine, not {url!r}")
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def _connection(url: str, timeout: float) -> http.client.HTTPConnection:
    host, port = local_address(url)
    if urlsplit(url).scheme == "http":
        return http.client.HTTPConnection(host, port, timeout=timeout)
    # The certificate is still checked. CHOKIDAAR_LIVE_CA names the root of a
    # local certificate authority, such as the one Caddy makes.
    context = ssl.create_default_context(cafile=os.environ.get("CHOKIDAAR_LIVE_CA") or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return http.client.HTTPSConnection(host, port, timeout=timeout, context=context)


def target(payload: dict) -> str:
    path = quote(payload.get("path", "/"), safe=AS_WRITTEN)
    query = quote(payload.get("query", ""), safe=AS_WRITTEN)
    return f"{path}?{query}" if query else path


def send(url: str, payload: dict, timeout: float = 30.0) -> tuple:
    """Returns (status, headers with lower-case names, body)."""
    headers = dict(CLIENT_HEADERS)
    headers.update({k.lower(): v for k, v in payload.get("headers", {}).items()})
    body = payload.get("body", "").encode("utf-8")
    connection = _connection(url, timeout)
    try:
        connection.putrequest(payload.get("method", "GET"), target(payload),
                              skip_host="host" in headers, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value.encode("utf-8"))
        if body:
            connection.putheader("content-length", str(len(body)))
        connection.endheaders(body or None)
        response = connection.getresponse()
        return (response.status, {k.lower(): v for k, v in response.getheaders()},
                response.read())
    finally:
        connection.close()


def is_block(status: int, headers: dict) -> bool:
    """Whether this is Chokidaar's refusal, not a 403 of the protected app."""
    return (status == 403 and headers.get("content-type", "").startswith("text/plain")
            and headers.get("x-content-type-options") == "nosniff")
