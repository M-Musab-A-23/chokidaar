# dashboard

Admin console: live request and block log, risk score per IP and endpoint, attack timeline, and generation and approval of suggested rules.

## Running

```
ADMIN_TOKEN=change-me LOG_DB=logs/chokidaar.db python -m dashboard
```

Then open http://127.0.0.1:8081 and enter the token once. It is kept in `sessionStorage`, so it is forgotten when the tab closes; **Sign out** forgets it straight away.

| Variable / option | Meaning |
| --- | --- |
| `ADMIN_TOKEN` | Required. The dashboard refuses to start without it. Use a long random value, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`. |
| `LOG_DB` | The proxy's SQLite request log, default `logs/chokidaar.db`. Point both at the same file. |
| `SUGGEST_URL`, `SUGGEST_MODEL` | The Ollama server for rule suggestions (see `proxy/README.md`). Without `SUGGEST_URL` the **Generate suggestions** panel is hidden. |
| `DASHBOARD_PORT`, `--port` | Port to listen on, default `8081`. `--port` wins. |
| `--host` | Address to listen on, default `127.0.0.1`. |

It can also be started with `uvicorn dashboard.app:create_app --factory --port 8081`.

With Docker, `ADMIN_TOKEN=... docker compose up` also starts the `dashboard` service on the same log volume as the proxy, published on `127.0.0.1:8081` only. The dashboard serves plain HTTP, so put it behind TLS before exposing it beyond the host.

## What it shows

The page refreshes every 5 seconds. Refreshing pauses while a request is open in the details panel, or with the pause button. Times are shown in the browser's local time. Dark and light themes; the choice is kept in `localStorage`.

- **Overview**: totals per decision over the whole log, requests and blocks per hour for the last 24 hours (hours with more than 3x the average blocks are marked), the most blocked IPs with their risk, pending suggestions and the latest requests.
- **Requests**: search over path and query, decision and IP filters, 100 rows per page, CSV export of the filtered rows (up to 10,000), and a details panel. Keys: `/` search, `J`/`K` older/newer, `Enter` open, `Esc` close.
- **Risk**: IP addresses and endpoints over the last 24 hours, ranked by risk score. Path segments that are only a number are grouped as `{n}`.
- **Rules**: suggestions with **Preview** (what the pattern matches in the log and in the built-in clean samples), **Approve** (needs an acknowledgement) and **Reject** (with undo). A running proxy picks up approvals within a few seconds. With a model server configured, **Preview run** and **Run and save** run the suggestion job; saving asks the model again, so results can differ from the preview.

The layout works from phone width up. The Space Grotesk, Inter and IBM Plex Mono faces (Latin subsets, from the Fontsource packages) are in `static/fonts` with their SIL Open Font License texts, so nothing is loaded from other sites.

### Risk score

`100 * sum(w * severity) / (sum(w) + 1)` over one IP's or endpoint's requests in the last 24 hours, where `w = 0.5 ** (age in hours / 24)` and severity is 1 for blocked, 0.7 for flagged, 0.5 for rate-limited and 0 for allowed. The `+ 1` keeps a single blocked request from scoring 100. The page calls 80 and up Critical, 60 High and 40 Medium.

## API

Every `/api` route needs `Authorization: Bearer <ADMIN_TOKEN>` and answers `401` without it. `/` and `/static/` need no token; they hold no data.

| Route | Returns |
| --- | --- |
| `GET /api/summary` | `{counts: {allow, block, flagged, rate_limited}, total, blocked_share}` |
| `GET /api/requests?limit=50&decision=&ip=&q=&before=` | Newest rows of the request log. `limit` is 1-500; `decision` is `allow`, `block`, `flagged` or `rate_limited`; `ip` is exact; `q` searches path and query, raw and URL-decoded; `before` is a row id, for older pages. |
| `GET /api/requests.csv?decision=&ip=&q=` | The matching rows as CSV, at most 10,000. Cells a spreadsheet would run as a formula are prefixed with `'`. |
| `GET /api/top-ips?limit=10` | `[{ip, blocks}]`, most blocks first. |
| `GET /api/timeline` | 24 entries `{hour, requests, blocks}`, oldest first; `hour` is the start of a UTC hour. |
| `GET /api/risk/ips?limit=25&ip=`, `GET /api/risk/endpoints?limit=25` | `{rows: [{key, requests, blocks, flagged, mean_ml, risk}], total, tiers}` |
| `GET /api/rules` | `[{id, attack_type, pattern, description}]`: built-in rules, then approved ones. |
| `GET /api/config` | `{suggest_enabled}` |
| `GET /api/suggestions?status=` | Rule proposals, optionally only `pending`, `approved` or `rejected`. |
| `GET /api/suggestions/{id}/preview` | `{scanned, matches, not_blocked, clean_hits, samples}`; `422` if the pattern cannot be used. |
| `POST /api/suggestions/run?dry_run=true` | Runs the suggestion job: `{dry_run, rows, groups, saved, duplicates, rejected}`. `404` without a model server, `409` while another run is going, `502` if the model fails. |
| `POST /api/suggestions/{id}/approve`, `/reject`, `/reset` | The updated proposal (`reset` makes it pending again), or `404` for an unknown id. |

## Security

Paths, queries, IPs, reasons and rule patterns in the log come from whoever sent the request. The API returns them as JSON data, and the page only ever puts them on screen as text (`textContent`), never as HTML. Every response carries a strict `Content-Security-Policy` (scripts and styles from the dashboard itself only, no framing), `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. The page loads nothing from other sites.
