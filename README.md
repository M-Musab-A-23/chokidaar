# chokidaar
Chokidaar --- AI-powered Web Application Firewall

## Running the executable

On Windows, Chokidaar can run as a single file with no Python install. Point it
at the app to protect and send your traffic to the port it listens on:

```powershell
chokidaar.exe --upstream http://localhost:3000 --port 8080
```

Then open http://localhost:8080. The trained model is packed into the
executable, so it starts without retraining.

| Option | Default | Meaning |
| --- | --- | --- |
| `--upstream URL` | (required) | The app to protect; must start with `http://` or `https://`. |
| `--port N` | `8080` | Port to listen on. |
| `--host ADDR` | `127.0.0.1` | Address to listen on; use `0.0.0.0` to accept connections from other machines. |
| `--mode block\|monitor` | `block` | `block` refuses malicious requests with a reason; `monitor` lets them through and only logs them. |
| `--log-db PATH` | `logs\chokidaar.db` | SQLite file for the request log. |

Run `chokidaar.exe --help` to see the same list. The same entry point works
from source with `python -m proxy.cli --upstream http://localhost:3000`.

### Building it

From the repository root, in a virtual environment:

```powershell
pip install -r requirements-dev.txt
powershell -ExecutionPolicy Bypass -File scripts\build_exe.ps1
```

The script trains the model (`python -m ml.train`) and builds
`dist\chokidaar.exe` with PyInstaller. `build\`, `dist\` and the generated
`chokidaar.spec` are not committed.

## Running with Docker

The compose file starts OWASP Juice Shop as the protected app (reachable only
inside the compose network) and Chokidaar in front of it on port 8080. The
classifier is trained when the image is built, not on every start.

```sh
docker compose up --build
```

Then open http://localhost:8080.

A normal request is passed through to the app:

```sh
curl -i "http://localhost:8080/rest/products/search?q=apple"
# HTTP/1.1 200 OK
```

An SQL injection attempt is blocked with a reason:

```sh
curl -i "http://localhost:8080/rest/products/search?q='%20OR%201=1--"
# HTTP/1.1 403 Forbidden
```

Set `MODE=monitor` to log suspicious requests without blocking them
(`MODE=monitor docker compose up`). Set `RATE_LIMIT_PER_MINUTE` to limit how
many requests one address may make; it is off by default. If another server sits
in front of Chokidaar, list its address in `TRUSTED_PROXIES` so visitors are told
apart (see `proxy/README.md`). The request log is kept at
`/data/chokidaar.db` on the `chokidaar-data` volume.

### HTTPS

`docker-compose.tls.yml` adds Caddy in front of both services, with a
certificate from Caddy's own local authority:

```sh
ADMIN_TOKEN=... docker compose -f docker-compose.yml -f docker-compose.tls.yml up --build
```

The proxy is then at https://localhost:8443 and the dashboard at
https://localhost:8444, both on this machine only. The browser warns about the
certificate until its root is trusted; to copy the root out of the container:

```sh
docker compose -f docker-compose.yml -f docker-compose.tls.yml cp tls:/data/caddy/pki/authorities/local/root.crt logs/caddy-root.crt
```

The proxy trusts Caddy, and only Caddy, to say which address a visitor has. The
plain ports 8080 and 8081 stay open as before.

To run the rule suggestion job against the stack's log, with Ollama running on
the host:

```sh
SUGGEST_URL=http://host.docker.internal:11434 docker compose up -d
docker compose exec dashboard python -m proxy.suggest --dry-run
```
