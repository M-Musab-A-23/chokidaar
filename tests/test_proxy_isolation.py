"""The proxy sends one visitor's request and nothing else: no cookie the app gave
to someone else, and no header the visitor did not send."""
import httpx
import pytest

from proxy.app import create_app
from proxy.config import Settings
from proxy.logstore import LogStore
from tests.proxy_fakes import UPSTREAM, benign

pytestmark = pytest.mark.anyio


class Upstream:
    """Signs in whoever asks for /login and notes the headers of every request."""

    def __init__(self):
        self.seen = []

    def __call__(self, request):
        self.seen.append(request.headers)
        cookie = {"set-cookie": "session=alice; Path=/"} if request.url.path == "/login" else {}
        return httpx.Response(200, headers=cookie, stream=httpx.ByteStream(b"ok"))


async def visit(app, path, headers=None):
    """One visitor, with no memory of earlier ones, sending only `headers`."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://waf") as visitor:
        visitor.headers.clear()
        return await visitor.get(path, headers=headers)


@pytest.fixture
def upstream():
    return Upstream()


@pytest.fixture
def app(upstream, tmp_path):
    return create_app(Settings(upstream_url=UPSTREAM), transport=httpx.MockTransport(upstream),
                      predictor=benign, recorder=lambda *a, **k: None,
                      store=LogStore(str(tmp_path / "log.db")))


async def test_a_cookie_set_for_one_visitor_is_not_sent_for_the_next(app, upstream):
    signed_in = await visit(app, "/login")
    assert signed_in.headers["set-cookie"] == "session=alice; Path=/"
    await visit(app, "/account")
    assert "cookie" not in upstream.seen[1]


async def test_a_visitor_keeps_their_own_cookie(app, upstream):
    await visit(app, "/login")
    await visit(app, "/account", {"cookie": "session=bob"})
    assert upstream.seen[1].get_list("cookie") == ["session=bob"]


async def test_no_header_is_added_that_the_visitor_did_not_send(app, upstream):
    await visit(app, "/")
    assert set(upstream.seen[0]) == {"host"}


async def test_the_visitors_own_headers_are_passed_on(app, upstream):
    sent = {"accept-encoding": "br", "user-agent": "browser", "accept": "text/html"}
    await visit(app, "/", sent)
    assert {name: upstream.seen[0][name] for name in sent} == sent
