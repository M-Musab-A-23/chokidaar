# Demo script

A walk through Chokidaar: normal traffic, three attacks, the dashboard, and a new rule that starts blocking without a restart.

The main path uses Docker, with OWASP Juice Shop as the protected app. The commands are for a Linux shell (on Windows, an Ubuntu terminal under WSL). Without Docker, see [Without Docker](#without-docker).

## Before the day

- Run the whole script once. The first `docker compose up --build` downloads images and trains the classifier, which takes a few minutes and needs a network connection.
- Free ports 8080 and 8081: stop any proxy or dashboard that is already running.
- The classifier no longer blocks any of the 49 normal sample requests, but ordinary requests that look like attacks (a search for `../` or `alert()`) can still be blocked. Use the requests below, which have been tried. If browsing Juice Shop by hand shows a block page, check the reason it gives.

## 1. Start with an empty log

From the repository root:

```sh
export ADMIN_TOKEN=changeme        # use a long random value anywhere but a local demo
docker compose down -v             # deletes the log and rules from earlier runs
docker compose up --build -d
```

Keep this terminal open for the whole demo. Wait until this prints `200`:

```sh
curl -s -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:8080/"
```

Open the dashboard at http://localhost:8081 and sign in with the token.

## 2. A normal request passes

```sh
curl -i "http://127.0.0.1:8080/rest/products/search?q=apple"
```

Expected: `200` and a list of products from Juice Shop. Point out that the proxy is invisible to a normal visitor.

## 3. Three attacks are refused

SQL injection (`' OR 1=1--`):

```sh
curl -i "http://127.0.0.1:8080/rest/products/search?q=%27%20OR%201=1--"
```

Cross-site scripting (`<script>alert(1)</script>`):

```sh
curl -i "http://127.0.0.1:8080/rest/products/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
```

Path traversal (`../../../etc/passwd`):

```sh
curl -i "http://127.0.0.1:8080/rest/products/search?q=../../../etc/passwd"
```

Expected each time: `403 Forbidden` and a plain-language reason. The attack never reaches the app.

## 4. What the admin sees

In the dashboard:

1. **Overview**: the totals, the hourly chart and the most blocked addresses.
2. **Requests**: filter to blocked, open one, and show the rule that matched, the reason and the body hash. Request bodies are never stored.
3. **IP risk** and **Endpoint risk**: which sources and paths are under attack.

## 5. A new rule, approved while running

This request is let through for now. It stands for a probe that no built-in rule knows:

```sh
curl -s -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:8080/rest/products/search?q=envdump"
```

Expected: `200`.

Create a suggestion for it. This stands in for the language model, so the demo does not depend on one:

```sh
docker compose exec dashboard python -c "from proxy.logstore import LogStore; print(LogStore().add_proposal(pattern='envdump', attack_type='cmdi', rationale='Probe for an environment dump (added for the demo).'))"
```

It prints the new suggestion's number (`None` means it already exists; start again from step 1).

In the dashboard open **Rules**:

1. **Preview** shows what the pattern matches in the log and that it hits none of the clean samples.
2. **Approve**, tick the acknowledgement and confirm.

Wait about five seconds, then send the same request again:

```sh
curl -i "http://127.0.0.1:8080/rest/products/search?q=envdump"
```

Expected: `403`, with no restart.

### With a real model (optional)

If an [Ollama](https://ollama.com) server runs on the host with a model downloaded, suggestions can come from it instead. Start the stack with its address, then use **Preview run** or **Run and save** on the Rules page, or the command below. The default model is `llama3.1`; `llama3.2` is less than half the size and has been tried. On Linux and WSL, Ollama must listen beyond `127.0.0.1` (`OLLAMA_HOST=0.0.0.0`) for the containers to reach it.

```sh
SUGGEST_URL=http://host.docker.internal:11434 SUGGEST_MODEL=llama3.2 docker compose up -d
docker compose exec dashboard python -m proxy.suggest --dry-run
```

What a model proposes differs from run to run, and proposals that match clean samples are rejected automatically. A run usually takes 30 to 80 seconds on a laptop without a graphics card; now and then one passes the two-minute limit and fails, and running it again helps. Small models write weak patterns: in tries with `llama3.2`, several of those that passed the checks were too broad or matched nothing useful. Show **Preview run**, and approve the hand-written proposal above, not one of the model's. Try this beforehand.

## 6. Rate limiting (optional)

```sh
RATE_LIMIT_PER_MINUTE=5 docker compose up -d
sleep 10
for i in 1 2 3 4 5 6 7 8; do
  curl -s -o /dev/null -w "%{http_code} " -H "X-Forwarded-For: 203.0.113.$i" "http://127.0.0.1:8080/rest/products/search?q=apple"
done; echo
```

Expected: five `200`, then `429`. Each request claims a different address in `X-Forwarded-For`, and the claim is ignored. To turn the limit off again: `docker compose up -d`.

## 7. Finish

```sh
docker compose down        # keeps the log; add -v to delete it
```

## Without Docker

On Windows, with the virtual environment from the [integration guide](integration.md#7-running-everything-locally), use three PowerShell terminals in the repository root. The protected app is a small file server, so normal requests use `/?q=apple` and it has no product search.

```powershell
# 1: the protected app
.\.venv\Scripts\python.exe -m http.server 3000 --bind 127.0.0.1 --directory docs

# 2: the proxy
.\.venv\Scripts\python.exe -m proxy.cli --upstream http://127.0.0.1:3000 --port 8080

# 3: the dashboard
$env:ADMIN_TOKEN = "changeme"; .\.venv\Scripts\python.exe -m dashboard
```

Follow steps 2 to 5 from a fourth terminal, with `curl.exe` in place of `curl` and `/?q=...` in place of `/rest/products/search?q=...`:

```powershell
curl.exe -i "http://127.0.0.1:8080/?q=apple"
curl.exe -i "http://127.0.0.1:8080/?q=%27%20OR%201=1--"
```

Create the suggestion in step 5 with:

```powershell
.\.venv\Scripts\python.exe -c "from proxy.logstore import LogStore; print(LogStore().add_proposal(pattern='envdump', attack_type='cmdi', rationale='Probe for an environment dump (added for the demo).'))"
```

The log is `logs\chokidaar.db`; delete it while the proxy and dashboard are stopped to start fresh.
