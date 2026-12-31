# Sentinel AI — Reproducible Local Deployment & Operations Guide

> **Security boundary:** Sentinel AI v1.0 is a **single-user, loopback-only** application. Do **not** expose ports beyond `127.0.0.1` or deploy for shared/remote multi-user access without adding authentication, authorization, TLS termination, and evidence access auditing.

## Local Docker Compose Deployment

> **Host blocker noted (December 31, 2026):** Docker was not installed on the development host during the v1.0 release cycle, so container builds and Compose runtime verification were not executed locally. Container definitions are validated in GitHub Actions (`.github/workflows/ci.yml`).

### Prerequisites
- Docker Engine / Docker Desktop with Compose v2.
- Optional: local Ollama on the host with `qwen3:8b`.

### Startup & Shutdown

```bash
# Copy environment template (never commit .env)
cp backend/.env.example backend/.env

# Build and start bound strictly to loopback
docker compose up --build -d

# Inspect health and logs
docker compose ps
docker compose logs --tail=50

# Stop without deleting persistent database volume
docker compose down
```

- Frontend UI: `http://127.0.0.1:5173/`
- Backend API & OpenAPI docs: `http://127.0.0.1:8000/docs`

### Host Ollama Connectivity Caveat

Sentinel AI enforces a **literal loopback IP check** on `OLLAMA_BASE_URL` (`validate_local_ollama_url()`), preventing accidental transmission of security findings to external services or unapproved hosts.
- When running **directly on the host** (standard Windows PowerShell workflow), `http://127.0.0.1:11434` connects directly to Ollama with no extra setup.
- When running **inside Docker**, container loopback (`127.0.0.1`) refers to the container itself, not the host. Do **not** weaken the loopback check or bind Ollama broadly to `0.0.0.0`. Either run the backend natively on the host for AI assessments, or use a dedicated loopback forwarder on the approved host network.

### Backup & Restore (`sentinel_data` Volume)

Always stop the backend before copying SQLite files:

```bash
docker compose stop backend
docker run --rm -v sentinel-ai_sentinel_data:/data -v "$PWD":/backup alpine \
  cp /data/sentinel.db /backup/sentinel-backup.db
docker compose start backend
```

To restore, stop the backend, copy the verified backup back to `/data/sentinel.db`, check permissions (`uid 10001`), and restart.

### Troubleshooting

- **`/health/ai` shows `offline` in Docker:** Expected unless a loopback forwarder reaches host Ollama. All non-AI features (ingestion, alerts, correlations, analyst review, reports) continue working normally.
- **Database schema upgrade fails on startup:** Stop the container, restore the pre-upgrade backup, and inspect `docker compose logs backend` for the sanitized error line.
- **Wazuh connector inside containers:** Keep credentials in runtime environment variables only, mount the lab CA PEM read-only, and keep TLS verification enabled.
