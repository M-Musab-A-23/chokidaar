import asyncio
import csv
import io
import re
import threading

import httpx
import pytest

from dashboard.app import create_app, model_client_from_env
from proxy.logstore import LogStore
from proxy.suggest import FakeClient, SuggestError

pytestmark = pytest.mark.anyio

TOKEN = "test-admin-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ANSWER = ('[{"pattern": "zz-marker", "attack_type": "sqli", "rationale": "seen"},'
          ' {"pattern": "(broken", "attack_type": "sqli", "rationale": "bad"}]')


@pytest.fixture
def store(tmp_path):
    return LogStore(str(tmp_path / "extras.db"))


@pytest.fixture(autouse=True)
def no_model_server(monkeypatch):
    monkeypatch.delenv("SUGGEST_URL", raising=False)


def log(store, decision="allow", path="/", query="", ip="198.51.100.1"):
    return store.add_request(method="GET", path=path, query=query, body=b"",
                             decision=decision, ip=ip)


def dashboard(store, model_client=None):
    app = create_app(store=store, token=TOKEN, model_client=model_client)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                             base_url="http://dashboard", headers=AUTH)


async def test_requests_can_be_searched_and_paged(store):
    ids = [log(store, path=f"/item/{i}") for i in range(4)]
    log(store, path="/other")
    async with dashboard(store) as c:
        r = await c.get("/api/requests", params={"q": "ITEM", "before": ids[2]})
    assert [row["path"] for row in r.json()] == ["/item/1", "/item/0"]


async def test_csv_has_the_filtered_rows_and_defuses_formulas(store):
    log(store, "block", path="/a", query="=HYPERLINK(1)")
    log(store, "allow", path="/b")
    async with dashboard(store) as c:
        r = await c.get("/api/requests.csv", params={"decision": "block"})
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    (row,) = csv.DictReader(io.StringIO(r.text))
    assert (row["path"], row["query"]) == ("/a", "'=HYPERLINK(1)")
    assert "body_hash" not in row


@pytest.mark.parametrize("path", ["/api/requests.csv", "/api/risk/ips", "/api/risk/endpoints",
                                  "/api/rules", "/api/config", "/api/suggestions/1/preview"])
async def test_new_routes_need_the_token(store, path):
    async with dashboard(store) as c:
        r = await c.get(path, headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401


async def test_risk_routes(store):
    log(store, "block", path="/users/5")
    async with dashboard(store) as c:
        ips = (await c.get("/api/risk/ips")).json()
        ends = (await c.get("/api/risk/endpoints")).json()
        none = (await c.get("/api/risk/ips", params={"ip": "192.0.2.9"})).json()
    assert ips["rows"][0]["key"] == "198.51.100.1" and ips["total"] == 1
    assert ends["rows"][0]["key"] == "/users/{n}"
    assert none["rows"] == []


async def test_rules_lists_built_in_and_approved_rules(store):
    store.approve(store.add_proposal(pattern="zz-marker", attack_type="xss"))
    store.add_proposal(pattern="not-yet", attack_type="xss")
    async with dashboard(store) as c:
        rules = (await c.get("/api/rules")).json()
    ids = [r["id"] for r in rules]
    assert "sqli-tautology" in ids and ids[-1] == "custom-1" and "custom-2" not in ids


async def test_preview_reports_matches_in_the_log_and_clean_samples(store):
    log(store, "block", path="/s", query="q=zz%2Dmarker")
    log(store, "allow", path="/t", query="q=zz-marker")
    log(store, "allow", path="/u")
    pid = store.add_proposal(pattern="zz-marker", attack_type="sqli")
    async with dashboard(store) as c:
        r = await c.get(f"/api/suggestions/{pid}/preview")
        missing = await c.get("/api/suggestions/99/preview")
    assert r.json() == {"scanned": 3, "matches": 2, "not_blocked": 1, "clean_hits": 0,
                        "samples": ["/t?q=zz-marker", "/s?q=zz%2Dmarker"]}
    assert missing.status_code == 404


async def test_preview_of_a_broken_pattern_is_422(store):
    pid = store.add_proposal(pattern="(broken", attack_type="sqli")
    async with dashboard(store) as c:
        r = await c.get(f"/api/suggestions/{pid}/preview")
    assert r.status_code == 422


async def test_reset_undoes_a_rejection(store):
    pid = store.add_proposal(pattern="zz-marker", attack_type="sqli")
    store.reject(pid)
    async with dashboard(store) as c:
        r = await c.post(f"/api/suggestions/{pid}/reset")
    assert r.json()["status"] == "pending"


def test_a_model_server_is_configured_only_with_suggest_url():
    assert model_client_from_env({}) is None
    assert model_client_from_env({"SUGGEST_URL": "  "}) is None
    assert model_client_from_env({"SUGGEST_URL": "http://m:1"}).url == "http://m:1"


async def test_generating_needs_a_configured_model_server(store):
    async with dashboard(store) as c:
        assert (await c.get("/api/config")).json() == {"suggest_enabled": False}
        assert (await c.post("/api/suggestions/run")).status_code == 404


async def test_preview_run_saves_nothing_and_save_run_does(store):
    log(store, "block", path="/s", query="q=zz-marker")
    async with dashboard(store, FakeClient(ANSWER)) as c:
        assert (await c.get("/api/config")).json() == {"suggest_enabled": True}
        dry = (await c.post("/api/suggestions/run")).json()
        assert store.proposals() == []
        saved = (await c.post("/api/suggestions/run", params={"dry_run": "false"})).json()
    assert (dry["rows"], dry["groups"], len(dry["saved"]), dry["saved"][0]["id"]) == (1, 1, 1, None)
    assert dry["rejected"][0]["pattern"] == "(broken"
    assert saved["saved"][0]["id"] == store.proposals()[0]["id"]


class Failing:
    def complete(self, prompt):
        raise SuggestError("no answer")


async def test_a_failed_run_is_502_and_frees_the_lock(store):
    log(store, "block")
    async with dashboard(store, Failing()) as c:
        first = await c.post("/api/suggestions/run")
        second = await c.post("/api/suggestions/run")
    assert (first.status_code, second.status_code) == (502, 502)
    assert first.json()["detail"] == "no answer"


async def test_only_one_run_at_a_time(store):
    log(store, "block")
    entered, release = threading.Event(), threading.Event()

    class Slow:
        def complete(self, prompt):
            entered.set()
            release.wait(5)
            return "[]"

    async with dashboard(store, Slow()) as c:
        first = asyncio.create_task(c.post("/api/suggestions/run"))
        await asyncio.to_thread(entered.wait, 5)
        second = await c.post("/api/suggestions/run")
        release.set()
        assert (await first).status_code == 200
    assert second.status_code == 409


async def test_page_has_no_inline_script_or_style(store):
    async with dashboard(store) as c:
        html = (await c.get("/")).text
    assert "<style" not in html and " style=" not in html and " onclick=" not in html.lower()
    assert html.count("<script") == 1 and 'src="/static/app.js"' in html


async def test_every_font_the_page_asks_for_is_served_by_the_dashboard(store):
    async with dashboard(store) as c:
        css = (await c.get("/static/app.css")).text
        urls = re.findall(r'url\("([^"]+)"\)', css)
        assert urls and all(u.startswith("/static/fonts/") for u in urls)
        for url in urls:
            r = await c.get(url)
            assert (r.status_code, r.headers["content-type"], r.content[:4]) == (200, "font/woff2", b"wOF2")
        for name in ("space-grotesk", "inter", "ibm-plex-mono"):
            assert "SIL OPEN FONT LICENSE" in (await c.get(f"/static/fonts/OFL-{name}.txt")).text


def _luminance(colour: str) -> float:
    channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


async def test_light_theme_text_colours_are_readable(store):
    async with dashboard(store) as c:
        css = (await c.get("/static/app.css")).text
    block = re.search(r':root\[data-theme="light"\] \{(.*?)\}', css, re.S).group(1)
    colours = dict(re.findall(r"--([\w]+): (#[0-9A-Fa-f]{6})", block))
    background = _luminance(colours["bg"])
    for name in ("text", "text2", "muted", "brass", "block", "flag", "rate", "allow", "info"):
        ratio = (background + 0.05) / (_luminance(colours[name]) + 0.05)
        assert ratio >= 5, f"--{name} has a contrast of only {ratio:.1f}"
