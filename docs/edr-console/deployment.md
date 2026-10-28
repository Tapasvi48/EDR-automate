# Deploying the EDR Asset Console

The EDR Asset Console is one container: a FastAPI backend that serves the API and the built Next.js UI, with its data
in SQLite. It only needs **outbound HTTPS to your CrowdStrike cloud** (e.g. `api.crowdstrike.com`); nothing connects
to it except your users' browsers. Feature documentation is in [README.md](README.md).

| | |
|---|---|
| Port | `8765` |
| Data | `/data` (volume): `edr_assets.db` — hosts, history, LOB inventories, the Falcon API client — and `uploads/` |
| Runs as | non-root user `edr` (uid 10001) |
| Health | `GET /api/sync/status` (the image's healthcheck calls it) |
| Image | `Dockerfile` in the repository root (code: `app/`, UI: `frontend/`) |

## Get only the EDR code

The repository also holds the External ASM product (`easm/`). To check out only the EDR console:

```bash
git clone --filter=blob:none --sparse https://github.com/Tapasvi48/EDR-automate.git
cd EDR-automate
git sparse-checkout set app frontend tests scripts docs/edr-console
```

The root files (`Dockerfile`, `docker-compose.yml`, `requirements.txt`, `run.sh`, `.env.example`) come with every
sparse checkout. `git sparse-checkout disable` brings back everything.

## 1. Run with Docker Compose (from source)

```bash
cp .env.example .env            # optional: Falcon client, login
APP_USERNAME=admin APP_PASSWORD='choose-a-strong-password' docker compose up -d --build
docker compose ps               # STATUS: healthy
```

Open `http://<host>:8765`, sign in, then **Sync & settings** → enter the CrowdStrike API client (scope **Hosts: Read**;
other features list the scopes they need) → **Test connection** → **Save & sync now**.

## 2. Run a prebuilt image

```bash
docker run -d --name edr-asset-console --restart unless-stopped \
  -p 8765:8765 -v edr-data:/data \
  -e APP_USERNAME=admin -e APP_PASSWORD='choose-a-strong-password' \
  <registry>/<namespace>/edr-asset-console:latest
```

### Build and push the image (amd64 + arm64)

The UI stage builds once on the native platform; only the small Python runtime is per-architecture.

```bash
docker login
docker buildx create --name edr-multi --driver docker-container      # once per machine
docker buildx build --builder edr-multi --platform linux/amd64,linux/arm64 \
  -t <registry>/<namespace>/edr-asset-console:$(date -u +%Y.%m.%d) \
  -t <registry>/<namespace>/edr-asset-console:latest --push .
```

## 3. Run without Docker

```bash
./run.sh            # creates .venv (Python 3.11), builds the UI once, starts http://127.0.0.1:8765
./run.sh --demo     # sample data in data/demo.db — the real database is untouched, syncing off
./run.sh --rebuild  # rebuild the UI first
```

Needs Python 3.11+ and Node 22 (for the UI build). `HOST` / `PORT` come from `.env`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `APP_USERNAME` / `APP_PASSWORD` | empty | Login for the whole console (HTTP basic). **Set both** whenever the port is reachable by anyone else |
| `FALCON_CLIENT_ID` / `FALCON_CLIENT_SECRET` | empty | Falcon API client. Normally entered in the UI instead; used only when nothing is saved there |
| `FALCON_BASE_URL` | `us-1` | `us-1`, `us-2`, `eu-1`, `us-gov-1` or a full URL |
| `FALCON_MEMBER_CID` | empty | MSSP / Flight Control child CID |
| `DB_PATH` | `data/edr_assets.db` (`/data/edr_assets.db` in the image) | SQLite database; `uploads/` sits next to it |
| `DEMO` | off | `1`: sample data in a separate `demo.db`, syncing off |
| `HOST` / `PORT` | `127.0.0.1` / `8765` (`0.0.0.0` in the image) | Listen address |
| `TZ` | `UTC` | Time zone for schedules and reports |

AI, Falcon MCP, Splunk and the other integrations are configured in the UI (**Sync & settings**, **Connectors**) and
stored in the database.

## Security

- Put HTTPS in front (nginx, Caddy, Traefik or a cloud load balancer) when anyone reaches it over a network, and keep
  `APP_USERNAME` / `APP_PASSWORD` set: basic auth over plain HTTP sends the password readable.
- The Falcon client secret is stored in the database and never sent back to the browser; give the client the read
  scopes only.
- Back up `/data` — it holds the API credentials.

## Backup, restore, upgrade

```bash
# backup (consistent copy while running)
docker exec edr-asset-console python -c "import sqlite3; s=sqlite3.connect('/data/edr_assets.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close()"
docker cp edr-asset-console:/data/backup.db ./edr_assets-$(date +%F).db

# upgrade
docker compose pull && docker compose up -d          # prebuilt image
docker compose up -d --build                         # from source
```

The database migrates itself on start.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Test connection: 401 / 403 | Wrong client or missing scope — the message names the scope. Create the client under Falcon → Support and resources → API clients and keys |
| Test connection: cannot reach the cloud | Outbound HTTPS to `api.<region>.crowdstrike.com` is blocked, or the region is wrong |
| Container `unhealthy` | `docker compose logs edr-dashboard` — usually an unwritable `/data` volume |
| Login prompt loops | `APP_USERNAME` / `APP_PASSWORD` differ from what you type; they are case-sensitive |
| Sync history shows partial data | **Sync & settings → CrowdStrike API features → Check every feature now** lists which scope is missing |
