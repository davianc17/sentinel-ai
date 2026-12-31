# Sentinel AI — Reproducible Local Deployment & Operations Guide

> **Security boundary:** Sentinel AI v1.0 is a **single-user, loopback-only** application. Do **not** expose ports beyond `127.0.0.1` or deploy for shared/remote multi-user access without adding authentication, authorization, TLS termination, and evidence access auditing.

## Local Docker Compose Deployment

> **Verified locally (December 31, 2026):** Validated on Docker Desktop (Engine 29.10.2, Compose 5.8.1, WSL 2 Linux backend, `desktop-linux` context) using an isolated Compose project (`sentinel-v1-accept`) and fresh synthetic database volume.
> - **Backend image:** `255 MB` disk usage (`60.4 MB` content), non-root `sentinel` (`uid=10001`), `512 MiB` memory / `1.0` CPU limit, bound to `127.0.0.1:8000->8000/tcp`, healthy.
> - **Frontend image:** `74.7 MB` disk usage (`21.2 MB` content), unprivileged `nginx` (`uid=101`), `256 MiB` memory / `0.5` CPU limit, bound to `127.0.0.1:5173->8080/tcp`, healthy.
> - **Build context hygiene:** Subdirectory `backend/.dockerignore` and `frontend/.dockerignore` keep contexts tiny (`2.97 kB` backend, `1.52 kB` frontend) with zero `.db`, `.env*`, `.pem`, or `.key` files baked into either image.
> - **Verified persistence & backup/restore:** Analyst reviews persisted across `docker compose up -d --force-recreate backend`, SQLite auto-migrated `v7 -> v8` cleanly on startup, and backup/restore matched SHA-256 `5d5779740806dfd75f2e0dc405e1949175c6e9f61668721d3c3066c8595661d8` bit-for-bit.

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

### Host Ollama Connectivity (Opt-In Docker Host Gateway)

Sentinel AI preserves **strict literal loopback-only** validation (`127.0.0.1`, `::1`, etc.) on `OLLAMA_BASE_URL` by default (`SENTINEL_ALLOW_DOCKER_HOST_OLLAMA=false`).

For local Docker Desktop deployments, `docker-compose.yml` explicitly opts into `SENTINEL_ALLOW_DOCKER_HOST_OLLAMA=true` with `OLLAMA_BASE_URL=http://host.docker.internal:11434`. This keeps Windows Ollama bound to loopback only—no LAN exposure, no TLS weakening, and no Windows firewall changes.

**Security controls & threat assessment:**
- **Exact host & port pinning:** Only the exact hostname `host.docker.internal` on TCP port `11434` is permitted when opted in. All other hostnames, ports, LAN IPs, userinfo (`@`), query strings, fragments, and non-root paths are rejected.
- **DNS rebinding / SSRF guard:** Every resolution of `host.docker.internal` is verified against explicit private/loopback networks (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1/128`, `fc00::/7`). Public IPs, RFC 5737 TEST-NET, link-local/metadata (`169.254.169.254`), and unspecified (`0.0.0.0`) addresses are rejected (explicit CIDR checks avoid Python 3.12's `is_private` quirk that marks TEST-NET as private).
- **Transport hardening:** Both `/api/generate` and `/api/tags` disable redirects (`follow_redirects=False`) and environment proxies (`trust_env=False`). Synthetic-only inference enforcement is unchanged.
- **Verified (December 31, 2026):** Containerized `GET /health/ai` reports `{"provider":"ollama","model":"qwen3:8b","status":"ready","model_available":true}`. End-to-end `POST /api/correlation-cases/3/analyze` through the frontend nginx proxy completed in `6.624 s` with 22 valid snapshot references, and `GET /api/correlation-cases/3/assessments` returned the persisted assessment (`id=1`) after `docker compose --force-recreate backend`.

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
