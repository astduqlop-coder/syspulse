# syspulse

[![CI/CD](https://github.com/astduqlop-coder/syspulse/actions/workflows/ci.yml/badge.svg)](https://github.com/astduqlop-coder/syspulse/actions/workflows/ci.yml)
[![Container Image on GHCR](https://img.shields.io/badge/ghcr.io-astduqlop--coder%2Fsyspulse-blue?logo=docker)](https://github.com/astduqlop-coder/syspulse/pkgs/container/syspulse)

Lightweight, container-hardened host telemetry microservice built with FastAPI (`0.166.0`), Uvicorn (`0.56.0`), and psutil (`7.2.2`). It exposes a self-contained HTML5 dashboard, JSON telemetry API, health check, and Prometheus `v0.0.4` metrics endpoint while adhering to 12-Factor configuration and strict HTTP security headers.

## Endpoints & Web Hardening

| Method | Path | Response Format | Payload / Behavior |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | `text/html; charset=utf-8` | Self-contained HTML5 dashboard polling `/api/metrics` every `SYSPULSE_REFRESH_SEC` seconds. |
| `GET` | `/health` | `application/json` | Returns `{"status": "ok", "service": "syspulse", "env": "<SYSPULSE_ENV>", "version": "0.1.0"}`. |
| `GET` | `/api/metrics` | `application/json` | Returns `hostname`, `node_label`, `os_pretty_name`, `kernel`, `arch`, `uptime_seconds`, `cpu_percent`, `memory` (`total_mb`, `used_mb`, `percent`), `disk_root` (`total_gb`, `used_gb`, `percent`), `load_avg` (`1m`, `5m`, `15m`), and `timestamp_utc`. |
| `GET` | `/metrics` | `text/plain; version=0.0.4; charset=utf-8` | Prometheus exposition gauges: `syspulse_node_info`, `syspulse_uptime_seconds`, `syspulse_cpu_percent`, `syspulse_memory_total_mb`, `syspulse_memory_used_mb`, `syspulse_memory_percent`, `syspulse_disk_root_total_gb`, `syspulse_disk_root_used_gb`, `syspulse_disk_root_percent`, `syspulse_load_average_1m`, `syspulse_load_average_5m`, `syspulse_load_average_15m`. |

### Security & Hardening Controls

- **HTTP Security Headers** (applied via middleware on all responses):
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
- **Anti-XSS Protections**:
  - Server-side escaping with `html.escape(..., quote=True)` for `node_label`, `env`, `__version__`, and `refresh_sec`.
  - Client-side DOM updates exclusively use `textContent` (no `innerHTML`, `outerHTML`, or `document.write`) and make zero external `http://` or `https://` requests.
- **Reduced Attack Surface & Telemetry Accuracy**:
  - FastAPI OpenAPI endpoints (`/docs`, `/redoc`, `/openapi.json`) are disabled (`404`).
  - OS detection checks `/host/etc/os-release` before `/etc/os-release`, falling back to `platform.system()` and `platform.release()`.
  - Prometheus label values escape `\`, `"`, and `\n`.
  - Single-line structured JSON request logging to stdout (`timestamp`, `level`, `logger`, `message`, `method`, `path`, `status_code`, `duration_ms`).

## CI/CD Pipeline

```mermaid
flowchart LR
    A["ruff check app tests"] --> B["pytest -q"]
    B --> C["Hadolint Dockerfile"]
    C --> D["Docker Buildx: python 3.12-alpine multi-stage, non-root 10001:10001"]
    D --> E["Trivy Scan: CRITICAL,HIGH, exit-code 1"]
    E --> F["Publish to GHCR: push to main or v*.*.*"]
```

## Configuration

All settings are loaded and validated from environment variables at startup (`app/config.py`). See `.env.example` for a sample configuration.

| Variable | Default (`app/config.py`) | `.env.example` Value | Validation Rules |
| :--- | :--- | :--- | :--- |
| `SYSPULSE_HOST` | `0.0.0.0` | `0.0.0.0` | String; no control characters (`< 32` or `127`) or whitespace. Blank falls back to `0.0.0.0`. |
| `SYSPULSE_PORT` | `8000` | `8000` | Integer between `1` and `65535`. |
| `SYSPULSE_ENV` | `dev` | `dev` | Matches `^[A-Za-z0-9._-]{1,32}$`. Blank falls back to `dev`. |
| `SYSPULSE_NODE_LABEL` | `socket.gethostname()` | `local-wsl` | Max `128` characters; no `\r`, `\n`, or `\0`. Blank falls back to hostname. |
| `SYSPULSE_REFRESH_SEC` | `5` | `5` | Integer `>= 1`. |
| `SYSPULSE_LOG_LEVEL` | `INFO` | `INFO` | Case-insensitive; normalized to `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. |

## Local Development

Requires Python `3.12`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
ruff check app tests
pytest -q
python -c "import uvicorn; from app.config import load_settings; s = load_settings(); uvicorn.run('app.main:app', host=s.host, port=s.port, log_level=s.log_level.lower(), access_log=False)"
```

## Hardened Container Deployment (GHCR)

The container image runs as non-root user `syspulse` (`10001:10001`) on `python:3.12-alpine`, exposes port `8000`, and includes a built-in `HEALTHCHECK` against `/health`:

```bash
docker run -d --name syspulse \
  --read-only \
  --tmpfs /tmp \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -p 8000:8000 \
  ghcr.io/astduqlop-coder/syspulse:latest
```

## Verification

Verify the health and Prometheus metrics endpoints with `curl`:

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/metrics
```

## Infrastructure Automation

Automated provisioning, firewall rules, and deployment playbooks are maintained in the companion Ansible repository: [devops-lab](https://github.com/astduqlop-coder/devops-lab).
