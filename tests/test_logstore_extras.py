import sqlite3
from datetime import datetime, timezone

import pytest

from proxy.logstore import LogStore, endpoint_of

NOW = datetime(2026, 11, 11, 12, tzinfo=timezone.utc)


@pytest.fixture
def store(tmp_path):
    return LogStore(str(tmp_path / "extras.db"))


def add(store, decision="allow", ip="198.51.100.1", path="/", query="", hours_ago=0, score=None):
    ts = datetime.fromtimestamp(NOW.timestamp() - hours_ago * 3600, timezone.utc)
    return store.add_request(method="GET", path=path, query=query, body=b"", decision=decision,
                             ip=ip, ml_score=score, ts=ts.isoformat(timespec="milliseconds"))


def test_search_covers_path_and_query_raw_and_decoded(store):
    add(store, path="/Products", query="id=1%20UNION%20SELECT")
    add(store, path="/about")
    add(store, path="/100%_sure")
    assert [r["path"] for r in store.recent(search="union select")] == ["/Products"]
    assert [r["path"] for r in store.recent(search="%20union")] == ["/Products"]
    assert [r["path"] for r in store.recent(search="products")] == ["/Products"]
    assert [r["path"] for r in store.recent(search="%_")] == ["/100%_sure"]


def test_before_id_pages_to_older_rows(store):
    ids = [add(store, path=f"/{i}") for i in range(5)]
    assert [r["path"] for r in store.recent(2, before_id=ids[3])] == ["/2", "/1"]


def test_endpoint_replaces_numeric_segments_only():
    assert endpoint_of("/api/v2/users/1042/profile") == "/api/v2/users/{n}/profile"
    assert endpoint_of("/orders/7") == "/orders/{n}"


def test_risk_per_ip(store):
    for _ in range(9):
        add(store, "block", "203.0.113.9", score=1.0)
    add(store, "allow", "198.51.100.1", score=0.2)
    add(store, "block", "192.0.2.1", hours_ago=25)   # outside the window
    result = store.risk("ip", now=NOW)
    assert result["total"] == 2
    top, quiet = result["rows"]
    assert top == {"key": "203.0.113.9", "requests": 9, "blocks": 9, "flagged": 0,
                   "mean_ml": 1.0, "risk": 90}
    assert (quiet["risk"], quiet["mean_ml"]) == (0, 0.2)
    assert result["tiers"] == {"critical": 1, "high": 0, "medium": 0, "low": 1}


def test_one_blocked_request_does_not_score_100_and_old_ones_weigh_less(store):
    add(store, "block", "a")
    add(store, "block", "b", hours_ago=23)
    new, old = store.risk("ip", now=NOW)["rows"]
    assert (new["key"], new["risk"]) == ("a", 50)
    assert old["risk"] < new["risk"]
    assert new["mean_ml"] is None


def test_risk_per_endpoint_groups_and_limits(store):
    add(store, "block", path="/users/1")
    add(store, "flagged", path="/users/2")
    add(store, path="/")
    result = store.risk("endpoint", limit=1, now=NOW)
    assert result["total"] == 2
    assert [(r["key"], r["requests"], r["blocks"], r["flagged"]) for r in result["rows"]] == [
        ("/users/{n}", 2, 1, 1)]


def test_risk_refuses_an_unknown_grouping(store):
    with pytest.raises(ValueError):
        store.risk("country")


OLD_SCHEMA = """
CREATE TABLE requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, ip TEXT, method TEXT NOT NULL,
    path TEXT NOT NULL, query TEXT NOT NULL DEFAULT '', body_hash TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'block', 'flagged')),
    rule_id TEXT, ml_score REAL, reason TEXT NOT NULL DEFAULT '');
CREATE TABLE rule_proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, pattern TEXT NOT NULL, attack_type TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending');
INSERT INTO requests (id, ts, method, path, body_hash, decision)
    VALUES (7, '2026-11-11T00:00:00.000+00:00', 'GET', '/kept', 'h', 'block');
INSERT INTO rule_proposals (pattern, attack_type) VALUES ('kept', 'sqli');
"""


def test_an_older_database_is_upgraded_in_place(tmp_path):
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.executescript(OLD_SCHEMA)
    conn.close()
    store = LogStore(path)
    new_id = add(store, "rate_limited", path="/new")
    assert new_id == 8
    assert [(r["id"], r["path"]) for r in store.recent()] == [(8, "/new"), (7, "/kept")]
    (proposal,) = store.proposals()
    assert (proposal["pattern"], proposal["created_at"]) == ("kept", None)
    with store.connect() as conn:
        names = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master")}
    assert {"requests_decision_ip", "requests_ts"} <= names
    assert "requests_new" not in names
    assert len(LogStore(path).recent()) == 2
