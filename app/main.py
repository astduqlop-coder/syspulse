"""FastAPI application factory, security middleware, and dashboard routes."""

from __future__ import annotations

import html
import json
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse

from app import __version__
from app.config import Settings, load_settings
from app.metrics import collect_metrics, format_prometheus_metrics

_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'unsafe-inline'; "
        "script-src 'unsafe-inline'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}

_REQUEST_EXTRA_FIELDS = ("method", "path", "status_code", "duration_ms")


class JsonLogFormatter(logging.Formatter):
    """Format log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in _REQUEST_EXTRA_FIELDS:
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def _configure_logging(log_level: str) -> logging.Logger:
    """Configure structured JSON logging without duplicating handlers."""
    logger = logging.getLogger("syspulse")
    logger.setLevel(log_level)
    logger.propagate = False

    if not any(getattr(h, "_syspulse_handler", False) for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        handler._syspulse_handler = True  # type: ignore[attr-defined]
        logger.addHandler(handler)

    for handler in logger.handlers:
        handler.setLevel(log_level)

    return logger


def _render_dashboard_html(settings: Settings) -> str:
    """Render the self-contained HTML5 telemetry dashboard."""
    escaped_label = html.escape(settings.node_label, quote=True)
    escaped_env = html.escape(settings.env, quote=True)
    escaped_version = html.escape(__version__, quote=True)
    escaped_refresh = html.escape(str(settings.refresh_sec), quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>syspulse - {escaped_label}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #0d1117;
      --card: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --accent: #58a6ff;
      --ok: #3fb950;
      --warn: #d29922;
      --crit: #f85149;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{
      max-width: 960px;
      margin: 0 auto;
      padding: 24px 16px;
    }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 20px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }}
    h1 {{
      margin: 0;
      font-size: 1.4rem;
      font-weight: 600;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--card);
      color: var(--accent);
      font-size: 0.8rem;
      margin-left: 8px;
    }}
    .meta {{
      color: var(--muted);
      font-size: 0.85rem;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 16px;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .card h2 {{
      margin: 0 0 10px 0;
      font-size: 0.9rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }}
    .metric-val {{
      font-size: 1.65rem;
      font-weight: 600;
      margin-bottom: 8px;
    }}
    .sub {{
      font-size: 0.85rem;
      color: var(--muted);
    }}
    .bar-track {{
      width: 100%;
      height: 10px;
      background: #21262d;
      border-radius: 999px;
      overflow: hidden;
      margin: 10px 0 6px 0;
    }}
    .bar-fill {{
      height: 100%;
      width: 0%;
      background: var(--ok);
      transition: width 0.25s ease;
    }}
    dl {{
      margin: 0;
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 6px 12px;
      font-size: 0.9rem;
    }}
    dt {{ color: var(--muted); }}
    dd {{ margin: 0; text-align: right; word-break: break-word; }}
    .status-err {{ color: var(--crit); }}
  </style>
</head>
<body data-refresh-sec="{escaped_refresh}">
  <main class="container">
    <header>
      <div>
        <h1>syspulse<span class="badge">{escaped_label}</span><span class="badge">{escaped_env}</span></h1>
        <div class="meta">v{escaped_version} &middot; refresh every <span id="refresh-interval">{escaped_refresh}</span>s</div>
      </div>
      <div class="meta" id="sync-status">Connecting...</div>
    </header>

    <section class="grid">
      <article class="card">
        <h2>Node</h2>
        <dl>
          <dt>Hostname</dt><dd id="hostname">-</dd>
          <dt>Label</dt><dd id="node-label">{escaped_label}</dd>
          <dt>OS</dt><dd id="os-name">-</dd>
          <dt>Kernel</dt><dd id="kernel">-</dd>
          <dt>Arch</dt><dd id="arch">-</dd>
          <dt>Uptime</dt><dd id="uptime">-</dd>
        </dl>
      </article>

      <article class="card">
        <h2>CPU</h2>
        <div class="metric-val" id="cpu-percent">-</div>
        <div class="bar-track"><div class="bar-fill" id="cpu-bar"></div></div>
        <div class="sub">Load avg (1m / 5m / 15m): <span id="load-avg">-</span></div>
      </article>

      <article class="card">
        <h2>Memory</h2>
        <div class="metric-val" id="mem-percent">-</div>
        <div class="bar-track"><div class="bar-fill" id="mem-bar"></div></div>
        <div class="sub" id="mem-detail">-</div>
      </article>

      <article class="card">
        <h2>Disk (/)</h2>
        <div class="metric-val" id="disk-percent">-</div>
        <div class="bar-track"><div class="bar-fill" id="disk-bar"></div></div>
        <div class="sub" id="disk-detail">-</div>
      </article>
    </section>
  </main>

  <script>
    (function () {{
      var root = document.body;
      var parsed = parseInt(root.dataset.refreshSec || "5", 10);
      var refreshSec = Number.isFinite(parsed) && parsed >= 1 ? parsed : 5;

      function clampPercent(value) {{
        var num = Number(value);
        if (!Number.isFinite(num)) {{
          return 0;
        }}
        return Math.min(100, Math.max(0, num));
      }}

      function setBar(barId, pct) {{
        var el = document.getElementById(barId);
        if (!el) {{
          return;
        }}
        var clamped = clampPercent(pct);
        el.style.width = clamped + "%";
        if (clamped >= 90) {{
          el.style.background = "var(--crit)";
        }} else if (clamped >= 75) {{
          el.style.background = "var(--warn)";
        }} else {{
          el.style.background = "var(--ok)";
        }}
      }}

      function formatUptime(seconds) {{
        var total = Math.max(0, Math.floor(Number(seconds) || 0));
        var d = Math.floor(total / 86400);
        var h = Math.floor((total % 86400) / 3600);
        var m = Math.floor((total % 3600) / 60);
        var s = total % 60;
        if (d > 0) {{
          return d + "d " + h + "h " + m + "m";
        }}
        return h + "h " + m + "m " + s + "s";
      }}

      function setText(id, text) {{
        var el = document.getElementById(id);
        if (el) {{
          el.textContent = text;
        }}
      }}

      function refreshMetrics() {{
        fetch('/api/metrics', {{ headers: {{ 'Accept': 'application/json' }} }})
          .then(function (resp) {{
            if (!resp.ok) {{
              throw new Error("HTTP " + resp.status);
            }}
            return resp.json();
          }})
          .then(function (data) {{
            setText("hostname", String(data.hostname || "-"));
            setText("node-label", String(data.node_label || "-"));
            setText("os-name", String(data.os_pretty_name || "-"));
            setText("kernel", String(data.kernel || "-"));
            setText("arch", String(data.arch || "-"));
            setText("uptime", formatUptime(data.uptime_seconds));

            var cpuPct = clampPercent(data.cpu_percent);
            setText("cpu-percent", cpuPct.toFixed(1) + "%");
            setBar("cpu-bar", cpuPct);

            var load = data.load_avg || {{}};
            setText(
              "load-avg",
              Number(load["1m"] || 0).toFixed(2) + " / " +
              Number(load["5m"] || 0).toFixed(2) + " / " +
              Number(load["15m"] || 0).toFixed(2)
            );

            var mem = data.memory || {{}};
            var memPct = clampPercent(mem.percent);
            setText("mem-percent", memPct.toFixed(1) + "%");
            setBar("mem-bar", memPct);
            setText(
              "mem-detail",
              Number(mem.used_mb || 0).toFixed(1) + " / " +
              Number(mem.total_mb || 0).toFixed(1) + " MiB"
            );

            var disk = data.disk_root || {{}};
            var diskPct = clampPercent(disk.percent);
            setText("disk-percent", diskPct.toFixed(1) + "%");
            setBar("disk-bar", diskPct);
            setText(
              "disk-detail",
              Number(disk.used_gb || 0).toFixed(2) + " / " +
              Number(disk.total_gb || 0).toFixed(2) + " GiB"
            );

            var statusEl = document.getElementById("sync-status");
            if (statusEl) {{
              statusEl.classList.remove("status-err");
              statusEl.textContent = "Updated " + String(data.timestamp_utc || "");
            }}
          }})
          .catch(function (err) {{
            var statusEl = document.getElementById("sync-status");
            if (statusEl) {{
              statusEl.classList.add("status-err");
              statusEl.textContent = "Error: " + String(err.message || "fetch failed");
            }}
          }});
      }}

      refreshMetrics();
      setInterval(refreshMetrics, refreshSec * 1000);
    }})();
  </script>
</body>
</html>
"""


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the syspulse FastAPI application."""
    resolved_settings = settings if settings is not None else load_settings()
    logger = _configure_logging(resolved_settings.log_level)

    application = FastAPI(
        title="syspulse",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @application.middleware("http")
    async def security_and_logging_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        start = time.perf_counter()
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        for header_name, header_value in _SECURITY_HEADERS.items():
            response.headers[header_name] = header_value

        logger.info(
            "http_request",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response

    @application.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "syspulse",
            "env": resolved_settings.env,
            "version": __version__,
        }

    @application.get("/api/metrics")
    def api_metrics() -> dict[str, Any]:
        return collect_metrics(resolved_settings)

    @application.get("/metrics")
    def prometheus_metrics() -> Response:
        payload = format_prometheus_metrics(collect_metrics(resolved_settings))
        return Response(
            content=payload,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @application.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        return HTMLResponse(content=_render_dashboard_html(resolved_settings))

    return application


app = create_app()
