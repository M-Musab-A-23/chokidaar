# attack tests

`payloads.json` lists malicious and benign payloads per attack type, each written as the request parts it is sent in.  Some are `multipart/form-data` uploads (a normal form and file upload must pass; an attack in a field, a file name or a text file must be blocked). `test_rule_payloads.py` checks the signature rules against all of them: a malicious payload must hit a rule of its attack type, a benign one must hit none. Add a payload there whenever a rule misses an attack or blocks a normal request.

## Live tests

`test_live.py` sends every payload through a running proxy in block mode, exactly as written (`live.py`). A malicious payload must get Chokidaar's `403`; a normal one must not be blocked, and the proxy must not fail it. A results table per attack type is printed at the end. Unlike the rule tests, this includes the classifier.

| Variable | Meaning |
| --- | --- |
| `CHOKIDAAR_LIVE_URL` | The proxy, e.g. `http://127.0.0.1:8080`. The tests are skipped without it. |
| `CHOKIDAAR_LIVE_CA` | For an `https://` proxy with a local certificate authority: the path of its root certificate. |
| `CHOKIDAAR_LIVE_UPSTREAM` | Optional: the protected app itself. A normal request must then get the same status through the proxy as from the app. |

```powershell
docker compose -f docker-compose.yml -f docker-compose.test.yml up --build -d
$env:CHOKIDAAR_LIVE_URL = "http://127.0.0.1:8080"
$env:CHOKIDAAR_LIVE_UPSTREAM = "http://127.0.0.1:3000"
pytest tests/attacks/test_live.py
```

Use `127.0.0.1`: on Windows `localhost` can add a delay to every request. Leave `RATE_LIMIT_PER_MINUTE` off, or most requests are refused with `429`.

Payloads are sent only to apps on this machine, never to any external site; the sender refuses other addresses.
