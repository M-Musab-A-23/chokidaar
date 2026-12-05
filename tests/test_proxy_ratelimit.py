import pytest

from proxy.config import from_env
from proxy.logstore import LogStore
from proxy.ratelimit import RateLimiter
from tests.proxy_fakes import benign, proxy_client


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def test_allows_the_limit_per_address_in_a_sliding_minute():
    clock = Clock()
    limiter = RateLimiter(2, clock)
    assert [limiter.allow("a") for _ in range(3)] == [True, True, False]
    assert limiter.allow("b")
    clock.now += 59
    assert not limiter.allow("a")
    clock.now += 2
    assert limiter.allow("a")


def test_quiet_addresses_are_forgotten():
    clock = Clock()
    limiter = RateLimiter(5, clock)
    for i in range(50):
        limiter.allow(str(i))
    clock.now += 61
    limiter.allow("new")
    assert len(limiter) == 1


def test_settings_come_from_the_environment():
    s = from_env({"UPSTREAM_URL": "http://app", "RATE_LIMIT_PER_MINUTE": "120",
                  "RULE_RELOAD_SECONDS": "0.5"})
    assert (s.rate_limit, s.rule_reload_seconds) == (120, 0.5)
    default = from_env({"UPSTREAM_URL": "http://app"})
    assert (default.rate_limit, default.rule_reload_seconds) == (0, 5.0)


@pytest.mark.parametrize("name, value", [
    ("RATE_LIMIT_PER_MINUTE", "-1"), ("RATE_LIMIT_PER_MINUTE", "many"),
    ("RULE_RELOAD_SECONDS", "-2"), ("RULE_RELOAD_SECONDS", "nan")])
def test_bad_settings_are_refused(name, value):
    with pytest.raises(ValueError, match=name):
        from_env({"UPSTREAM_URL": "http://app", name: value})


@pytest.mark.anyio
async def test_requests_over_the_limit_get_429_and_are_logged(tmp_path):
    store = LogStore(str(tmp_path / "limit.db"))
    asked = []

    def spy(request):
        asked.append(request)
        return benign(request)

    async with proxy_client("block", predictor=spy, store=store, rate_limit=2) as c:
        statuses = [(await c.get("/a")).status_code for _ in range(3)]
        refused = await c.get("/a")
    assert statuses == [200, 200, 429]
    assert refused.headers["retry-after"] == "60"
    assert refused.headers["content-type"].startswith("text/plain")
    assert len(asked) == 2, "a request over the limit is not classified"
    row = store.recent()[0]
    assert (row["decision"], row["ml_score"], row["rule_id"]) == ("rate_limited", None, None)
    assert row["reason"] == "Too many requests from this address in one minute."


@pytest.mark.anyio
async def test_monitor_mode_flags_but_forwards(tmp_path):
    store = LogStore(str(tmp_path / "limit.db"))
    async with proxy_client("monitor", store=store, rate_limit=1) as c:
        statuses = [(await c.get("/a")).status_code for _ in range(2)]
    assert statuses == [200, 200]
    assert (store.recent()[0]["decision"], store.recent()[0]["ml_score"]) == ("flagged", None)
