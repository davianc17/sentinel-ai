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

To enable host inference on Docker Desktop, set `SENTINEL_ALLOW_DOCKER_HOST_OLLAMA=true` in the shell before starting Compose. For example, use `$env:SENTINEL_ALLOW_DOCKER_HOST_OLLAMA = 'true'` in PowerShell. Compose defaults the endpoint to `http://host.docker.internal:11434`. Keep host Ollama bound to loopback. Compose passes only the named runtime settings and does not import `backend/.env`.

**Security controls & threat assessment:**
- The opt-in permits only the hostname `host.docker.internal` on TCP port `11434` in addition to literal loopback URLs. Userinfo, query strings, fragments, and non-root paths are rejected.
- All addresses returned by the preflight lookup must fall within `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1/128`, or `fc00::/7`. This excludes public, documentation, link-local, and unspecified addresses from the preflight allowlist.
- HTTPX resolves the hostname again at connection time. The preflight result does not pin the connected address, attest that a private address is the Docker host, or impose a separate DNS deadline. The residual risk is accepted for the local single-user setup with trusted Docker Desktop DNS, host networking, and Ollama. Leave host access disabled if those assumptions do not hold. Loopback port publishing is a network boundary and does not authenticate local clients.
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

Before upgrading an existing installation, stop the backend and back up its database. For native installations, back up `backend/data`. To restore Docker data, stop the backend, copy the verified backup back to `/data/sentinel.db`, check permissions (`uid 10001`), and restart.

### Troubleshooting

- **`/health/ai` shows `offline` in Docker:** Expected with host access disabled. If enabled, verify the Docker Desktop hostname resolves within the documented CIDRs and Ollama is listening on port `11434`. Non-AI workflows remain available.
- **Database schema upgrade fails on startup:** Stop the container, restore the pre-upgrade backup, and inspect `docker compose logs backend` for the sanitized error line.
- **Wazuh connector inside containers:** Keep credentials in runtime environment variables only, mount the lab CA PEM read-only, and keep TLS verification enabled.
