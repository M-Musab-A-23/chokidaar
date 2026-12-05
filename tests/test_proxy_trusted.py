import pytest

from proxy.clientip import client_address, parse_trusted
from proxy.config import from_env
from proxy.logstore import LogStore
from tests.proxy_fakes import proxy_client

# The address httpx's ASGITransport connects from.
PEER = "127.0.0.1"
TRUSTED = parse_trusted("127.0.0.1, 10.0.0.0/8, ::1")


@pytest.mark.parametrize("peer, forwarded, expected", [
    # Not from a trusted proxy: the header is ignored, whatever it says.
    ("198.51.100.7", ["203.0.113.1"], "198.51.100.7"),
    ("127.0.0.1", ["203.0.113.1"], "203.0.113.1"),
    # The client put an address in the header before the proxy appended the real one.
    ("127.0.0.1", ["1.1.1.1, 203.0.113.1"], "203.0.113.1"),
    # Two trusted proxies in a row, and the same across two headers.
    ("127.0.0.1", ["1.1.1.1, 203.0.113.1, 10.2.3.4"], "203.0.113.1"),
    ("127.0.0.1", ["1.1.1.1", "203.0.113.1", "10.2.3.4"], "203.0.113.1"),
    # Only trusted addresses: the furthest one is the origin.
    ("127.0.0.1", ["10.9.9.9, 10.2.3.4"], "10.9.9.9"),
    # Nothing usable.
    ("127.0.0.1", [], "127.0.0.1"),
    ("127.0.0.1", ["<script>"], "127.0.0.1"),
    ("127.0.0.1", ["203.0.113.1, nonsense, 10.2.3.4"], "10.2.3.4"),
    ("::ffff:127.0.0.1", ["2001:db8::5"], "2001:db8::5"),
    ("", ["203.0.113.1"], ""),
])
def test_client_address(peer, forwarded, expected):
    assert client_address(peer, forwarded, TRUSTED) == expected


def test_nothing_is_trusted_by_default():
    assert from_env({"UPSTREAM_URL": "http://app"}).trusted_proxies == ()
    assert client_address(PEER, ["203.0.113.1"], ()) == PEER


def test_trusted_proxies_are_read_from_the_environment():
    settings = from_env({"UPSTREAM_URL": "http://app", "TRUSTED_PROXIES": " 172.20.0.5 , 10.0.0.0/8,"})
    assert [str(n) for n in settings.trusted_proxies] == ["172.20.0.5/32", "10.0.0.0/8"]


@pytest.mark.parametrize("value", ["caddy", "10.0.0.1/8", "*", "10.0.0.0/40"])
def test_a_bad_entry_stops_the_proxy(value):
    with pytest.raises(ValueError, match="TRUSTED_PROXIES"):
        from_env({"UPSTREAM_URL": "http://app", "TRUSTED_PROXIES": value})


@pytest.mark.anyio
@pytest.mark.parametrize("trusted, logged", [("", PEER), (PEER, "203.0.113.9")])
async def test_the_log_uses_the_forwarded_address_only_from_a_trusted_proxy(tmp_path, trusted, logged):
    store = LogStore(tmp_path / "log.db")
    async with proxy_client(store=store, trusted=trusted) as c:
        await c.get("/page", headers={"x-forwarded-for": "203.0.113.9"})
    assert store.recent(1)[0]["ip"] == logged


@pytest.mark.anyio
async def test_a_made_up_header_does_not_escape_the_rate_limit(tmp_path):
    async with proxy_client(store=LogStore(tmp_path / "log.db"), rate_limit=2) as c:
        statuses = [(await c.get("/page", headers={"x-forwarded-for": f"203.0.113.{i}"})).status_code
                    for i in range(4)]
    assert statuses == [200, 200, 429, 429]


@pytest.mark.anyio
async def test_behind_a_trusted_proxy_each_client_has_its_own_limit(tmp_path):
    async with proxy_client(store=LogStore(tmp_path / "log.db"), rate_limit=1, trusted=PEER) as c:
        statuses = [(await c.get("/page", headers={"x-forwarded-for": address})).status_code
                    for address in ("203.0.113.1", "203.0.113.2", "203.0.113.1")]
    assert statuses == [200, 200, 429]
