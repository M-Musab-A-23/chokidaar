"""The request log: one SQLite row per request the proxy has decided on, plus
the rule proposals an admin reviews.

The database lives at LOG_DB (default logs/chokidaar.db). Request bodies are
never stored, only their SHA-256, so the log does not keep passwords or other
data people send.
"""
import hashlib
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

DEFAULT_PATH = os.path.join("logs", "chokidaar.db")
DECISIONS = ("allow", "block", "flagged", "rate_limited")
PROPOSAL_STATUSES = ("pending", "approved", "rejected")

# How much one request of each decision adds to a risk score.
SEVERITY = {"allow": 0.0, "block": 1.0, "flagged": 0.7, "rate_limited": 0.5}
RISK_WINDOW_HOURS = 24
# A request this many hours old counts half as much as a new one.
RISK_HALF_LIFE_HOURS = 24
RISK_GROUPS = ("ip", "endpoint")

REQUEST_COLUMNS = ("id, ts, ip, method, path, query, body_hash, decision,"
                   " rule_id, ml_score, reason")


def _requests_table(name: str) -> str:
    return f"""
CREATE TABLE IF NOT EXISTS {name} (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    ip        TEXT,
    method    TEXT NOT NULL,
    path      TEXT NOT NULL,
    query     TEXT NOT NULL DEFAULT '',
    body_hash TEXT NOT NULL,
    decision  TEXT NOT NULL CHECK (decision IN {DECISIONS}),
    rule_id   TEXT,
    ml_score  REAL,
    reason    TEXT NOT NULL DEFAULT ''
);
"""


REQUEST_INDEXES = (
    "CREATE INDEX IF NOT EXISTS requests_decision_ip ON requests (decision, ip)",
    "CREATE INDEX IF NOT EXISTS requests_ts ON requests (ts)",
)

SCHEMA = _requests_table("requests") + "".join(i + ";\n" for i in REQUEST_INDEXES) + f"""
CREATE TABLE IF NOT EXISTS rule_proposals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    rationale   TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN {PROPOSAL_STATUSES}),
    created_at  TEXT
);
"""


def _outdated(conn) -> tuple:
    """(the requests table is from before rate limiting, proposals have no
    creation time)."""
    sql = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'requests'").fetchone()[0]
    columns = [row[1] for row in conn.execute("PRAGMA table_info(rule_proposals)")]
    return "rate_limited" not in sql, "created_at" not in columns


def _migrate(conn) -> None:
    """Bring a database made by an earlier version up to date, keeping its rows.
    SQLite cannot change a CHECK constraint, so that table is rebuilt."""
    if not any(_outdated(conn)):
        return
    # The write lock first, then look again: the other process may have done it.
    conn.execute("BEGIN IMMEDIATE")
    try:
        old_requests, old_proposals = _outdated(conn)
        if old_requests:
            conn.execute(_requests_table("requests_new"))
            conn.execute(f"INSERT INTO requests_new ({REQUEST_COLUMNS})"
                         f" SELECT {REQUEST_COLUMNS} FROM requests")
            conn.execute("DROP TABLE requests")
            conn.execute("ALTER TABLE requests_new RENAME TO requests")
            for index in REQUEST_INDEXES:
                conn.execute(index)
        if old_proposals:
            conn.execute("ALTER TABLE rule_proposals ADD COLUMN created_at TEXT")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def endpoint_of(path: str) -> str:
    """The path with segments that are only a number replaced by {n}."""
    return re.sub(r"(?<=/)\d+(?=/|$)", "{n}", path)


def _searchable(path: str, query: str) -> str:
    """Path and query both as sent and URL-decoded, so a search for
    "union select" finds union%20select too."""
    raw = f"{path}?{query}" if query else path
    return f"{raw}\n{unquote_plus(raw)}".lower()


def path_from_env(environ=None) -> str:
    environ = os.environ if environ is None else environ
    return environ.get("LOG_DB", "").strip() or DEFAULT_PATH


class LogStore:
    """Opens a short-lived connection per call, so one store can be used from
    any thread. The tables are created on first use, not on construction, so a
    proxy whose log location is broken still starts and serves requests."""

    def __init__(self, path: str = None):
        self.path = path or path_from_env()
        self._ready = False

    @contextmanager
    def connect(self):
        """A connection that commits on success and is always closed."""
        if not self._ready:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            if not self._ready:
                conn.executescript(SCHEMA)
                _migrate(conn)
                self._ready = True
            with conn:
                yield conn
        finally:
            conn.close()

    def add_request(self, *, method: str, path: str, query: str, decision: str,
                    body: bytes = None, digest: str = None, ip: str = None,
                    rule_id: str = None, ml_score: float = None, reason: str = "",
                    ts: str = None) -> int:
        """Store one request and return its id. `body` is hashed here and the
        raw bytes go nowhere else. A caller that never holds the whole body
        passes `digest` instead: its SHA-256, or "" until it is known."""
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {', '.join(DECISIONS)}, got {decision!r}")
        if digest is None:
            digest = body_hash(body or b"")
        row = (ts or _now(), ip, method, path, query, digest,
               decision, rule_id, ml_score, reason)
        with self.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO requests (ts, ip, method, path, query, body_hash, decision,"
                " rule_id, ml_score, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", row)
            return cursor.lastrowid

    def set_body_hash(self, request_id: int, digest: str) -> None:
        """Fill in the hash of a body that was still arriving when the request
        was stored."""
        with self.connect() as conn:
            conn.execute("UPDATE requests SET body_hash = ? WHERE id = ?", (digest, request_id))

    def recent(self, limit: int = 50, decision: str = None, ip: str = None,
               search: str = None, before_id: int = None) -> list:
        """The newest requests first, as dicts, optionally only those with one
        decision, from one IP, with `search` in the path or query (any case,
        raw or URL-decoded) and/or older than the row `before_id`."""
        if decision is not None and decision not in DECISIONS:
            raise ValueError(f"decision must be one of {', '.join(DECISIONS)}, got {decision!r}")
        where, params = [], []
        if decision is not None:
            where.append("decision = ?")
            params.append(decision)
        if ip is not None:
            where.append("ip = ?")
            params.append(ip)
        if before_id is not None:
            where.append("id < ?")
            params.append(int(before_id))
        if search:
            where.append("instr(searchable(path, query), ?) > 0")
            params.append(search.lower())
        sql = "SELECT * FROM requests"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(0, int(limit)))
        with self.connect() as conn:
            conn.create_function("searchable", 2, _searchable, deterministic=True)
            return [dict(r) for r in conn.execute(sql, params)]

    def risk(self, by: str, limit: int = 25, ip: str = None, now: datetime = None) -> dict:
        """Risk per IP address or per endpoint over the last 24 hours:
        {"rows": the `limit` riskiest, "total": how many there are,
        "tiers": how many fall in each band of the score}.

        The score is 100 * sum(w * severity) / (sum(w) + 1), where w halves
        with every RISK_HALF_LIFE_HOURS of age; the + 1 keeps a single blocked
        request from scoring 100. `ip` limits the result to one address."""
        if by not in RISK_GROUPS:
            raise ValueError(f"by must be one of {', '.join(RISK_GROUPS)}, got {by!r}")
        now = now or datetime.now(timezone.utc)
        since = now - timedelta(hours=RISK_WINDOW_HOURS)
        sql = "SELECT ts, ip, path, decision, ml_score FROM requests WHERE ts >= ?"
        params = [since.astimezone(timezone.utc).isoformat(timespec="milliseconds")]
        if ip is not None:
            sql += " AND ip = ?"
            params.append(ip)
        groups = {}
        with self.connect() as conn:
            for row in conn.execute(sql, params):
                key = row["ip"] if by == "ip" else endpoint_of(row["path"])
                if key is None:
                    continue
                g = groups.get(key)
                if g is None:
                    g = groups[key] = {"key": key, "requests": 0, "blocks": 0, "flagged": 0,
                                       "ml_sum": 0.0, "ml_count": 0, "bad": 0.0, "weight": 0.0}
                age = max(0.0, (now - datetime.fromisoformat(row["ts"])).total_seconds() / 3600)
                weight = 0.5 ** (age / RISK_HALF_LIFE_HOURS)
                g["requests"] += 1
                g["blocks"] += row["decision"] == "block"
                g["flagged"] += row["decision"] == "flagged"
                g["weight"] += weight
                g["bad"] += weight * SEVERITY[row["decision"]]
                if row["ml_score"] is not None:
                    g["ml_sum"] += row["ml_score"]
                    g["ml_count"] += 1
        rows = [{"key": g["key"], "requests": g["requests"], "blocks": g["blocks"],
                 "flagged": g["flagged"],
                 "mean_ml": g["ml_sum"] / g["ml_count"] if g["ml_count"] else None,
                 "risk": round(100 * g["bad"] / (g["weight"] + 1))} for g in groups.values()]
        rows.sort(key=lambda r: (-r["risk"], -r["blocks"], r["key"]))
        tiers = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in rows:
            score = r["risk"]
            tiers["critical" if score >= 80 else "high" if score >= 60
                  else "medium" if score >= 40 else "low"] += 1
        return {"rows": rows[:max(0, int(limit))], "total": len(rows), "tiers": tiers}

    def counts(self) -> dict:
        """Number of requests per decision; every decision is present, even at 0."""
        totals = dict.fromkeys(DECISIONS, 0)
        with self.connect() as conn:
            for decision, n in conn.execute(
                    "SELECT decision, COUNT(*) FROM requests GROUP BY decision"):
                totals[decision] = n
        return totals

    def top_blocked_ips(self, limit: int = 10) -> list:
        """[(ip, blocks)] for the IPs with the most blocked requests, most first;
        ties are broken by IP so the order is stable."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT ip, COUNT(*) AS blocks FROM requests"
                " WHERE decision = 'block' AND ip IS NOT NULL"
                " GROUP BY ip ORDER BY blocks DESC, ip LIMIT ?", (max(0, int(limit)),))
            return [(r["ip"], r["blocks"]) for r in rows]

    def hourly(self, since: datetime) -> dict:
        """{'YYYY-MM-DDTHH': (requests, blocks)} per UTC hour for requests at or
        after `since`; hours without requests are left out."""
        start = since.astimezone(timezone.utc).isoformat(timespec="milliseconds")
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT substr(ts, 1, 13) AS hour, COUNT(*) AS requests,"
                " SUM(decision = 'block') AS blocks FROM requests"
                " WHERE ts >= ? GROUP BY hour ORDER BY hour", (start,))
            return {r["hour"]: (r["requests"], r["blocks"]) for r in rows}

    def blocked_and_flagged(self, limit: int = 200) -> list:
        """The newest blocked or flagged requests first, as dicts."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM requests WHERE decision IN ('block', 'flagged')"
                " ORDER BY id DESC LIMIT ?", (max(0, int(limit)),))
            return [dict(r) for r in rows]

    def add_proposal(self, *, pattern: str, attack_type: str, rationale: str = ""):
        """Store a pending rule proposal and return its id, or None if the same
        pattern was already proposed for the same attack type (whatever its
        status, so a rejected rule is not proposed again)."""
        with self.connect() as conn:
            if conn.execute("SELECT 1 FROM rule_proposals WHERE pattern = ? AND attack_type = ?",
                            (pattern, attack_type)).fetchone():
                return None
            cursor = conn.execute(
                "INSERT INTO rule_proposals (pattern, attack_type, rationale, created_at)"
                " VALUES (?, ?, ?, ?)", (pattern, attack_type, rationale, _now()))
            return cursor.lastrowid

    def proposals(self, status: str = None) -> list:
        """Rule proposals in the order they were made, optionally only those
        with one status."""
        if status is not None and status not in PROPOSAL_STATUSES:
            raise ValueError(f"status must be one of {', '.join(PROPOSAL_STATUSES)}, got {status!r}")
        with self.connect() as conn:
            if status is None:
                rows = conn.execute("SELECT * FROM rule_proposals ORDER BY id")
            else:
                rows = conn.execute("SELECT * FROM rule_proposals WHERE status = ? ORDER BY id",
                                    (status,))
            return [dict(r) for r in rows]

    def approve(self, proposal_id: int) -> None:
        """Mark a proposal approved; a running proxy loads it within a few seconds."""
        self._set_status(proposal_id, "approved")

    def reject(self, proposal_id: int) -> None:
        """Mark a proposal rejected; it is never loaded or proposed again."""
        self._set_status(proposal_id, "rejected")

    def reset(self, proposal_id: int) -> None:
        """Put a proposal back to pending (undoes a rejection)."""
        self._set_status(proposal_id, "pending")

    def _set_status(self, proposal_id: int, status: str) -> None:
        with self.connect() as conn:
            cursor = conn.execute("UPDATE rule_proposals SET status = ? WHERE id = ?",
                                  (status, int(proposal_id)))
            if cursor.rowcount == 0:
                raise KeyError(f"no rule proposal with id {proposal_id}")


def body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _now() -> str:
    # UTC ISO 8601 with milliseconds; sorts the same as time.
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
