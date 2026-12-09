"""System telemetry collection and Prometheus exposition formatting."""

from __future__ import annotations

import os
import platform
import socket
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil

from app.config import Settings

_MIB = 1024 * 1024
_GIB = 1024**3
_DEFAULT_OS_RELEASE_PATHS: tuple[Path, ...] = (
    Path("/host/etc/os-release"),
    Path("/etc/os-release"),
)


def _strip_wrapping_quotes(value: str) -> str:
    """Remove matching single or double quotes surrounding a value."""
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ('"', "'"):
        return stripped[1:-1]
    return stripped


def _extract_os_pretty_name(content: str) -> str:
    """Extract PRETTY_NAME or NAME + VERSION from os-release content."""
    fields: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        fields[key.strip()] = _strip_wrapping_quotes(raw_value)

    pretty_name = fields.get("PRETTY_NAME", "").strip()
    if pretty_name:
        return pretty_name

    name = fields.get("NAME", "").strip()
    version = fields.get("VERSION", "").strip()
    return f"{name} {version}".strip()


def read_os_pretty_name(
    os_release_path: Path | None = None,
    *,
    os_release_paths: Sequence[Path] = _DEFAULT_OS_RELEASE_PATHS,
) -> str:
    """Read a human-readable OS name from os-release with platform fallback."""
    candidates = (os_release_path,) if os_release_path is not None else os_release_paths
    for candidate in candidates:
        try:
            content = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        pretty_name = _extract_os_pretty_name(content)
        if pretty_name:
            return pretty_name

    return f"{platform.system()} {platform.release()}"


def collect_metrics(
    settings: Settings,
    os_release_path: Path | None = None,
) -> dict[str, Any]:
    """Collect host system metrics as a JSON-serializable dictionary."""
    vm = psutil.virtual_memory()
    du = psutil.disk_usage("/")

    try:
        l1, l5, l15 = os.getloadavg()
    except (OSError, AttributeError):
        l1, l5, l15 = 0.0, 0.0, 0.0

    return {
        "hostname": socket.gethostname(),
        "node_label": settings.node_label,
        "os_pretty_name": read_os_pretty_name(os_release_path),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "uptime_seconds": int(max(0, time.time() - psutil.boot_time())),
        "cpu_percent": round(float(psutil.cpu_percent(interval=None)), 1),
        "memory": {
            "total_mb": round(vm.total / _MIB, 1),
            "used_mb": round(vm.used / _MIB, 1),
            "percent": round(float(vm.percent), 1),
        },
        "disk_root": {
            "total_gb": round(du.total / _GIB, 2),
            "used_gb": round(du.used / _GIB, 2),
            "percent": round(float(du.percent), 1),
        },
        "load_avg": {
            "1m": round(l1, 2),
            "5m": round(l5, 2),
            "15m": round(l15, 2),
        },
        "timestamp_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }


def _escape_prom_label(value: str) -> str:
    """Escape backslash, double-quote, and newline for Prometheus label values."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _prom_gauge(name: str, help_text: str, value: float, labels: str = "") -> list[str]:
    """Build Prometheus v0.0.4 lines for a single gauge metric."""
    metric_line = f"{name}{{{labels}}} {value}" if labels else f"{name} {value}"
    return [
        f"# HELP {name} {help_text}",
        f"# TYPE {name} gauge",
        metric_line,
    ]


def format_prometheus_metrics(metrics: Mapping[str, Any]) -> str:
    """Render collected telemetry into Prometheus text exposition v0.0.4 format."""
    hostname = _escape_prom_label(str(metrics["hostname"]))
    node_label = _escape_prom_label(str(metrics["node_label"]))
    os_name = _escape_prom_label(str(metrics["os_pretty_name"]))
    arch = _escape_prom_label(str(metrics["arch"]))
    info_labels = (
        f'hostname="{hostname}",node_label="{node_label}",os="{os_name}",arch="{arch}"'
    )

    memory = metrics["memory"]
    disk_root = metrics["disk_root"]
    load_avg = metrics["load_avg"]

    gauge_specs: list[tuple[str, str, float, str]] = [
        ("syspulse_node_info", "Static host metadata for the syspulse node.", 1, info_labels),
        ("syspulse_uptime_seconds", "System uptime in seconds.", metrics["uptime_seconds"], ""),
        ("syspulse_cpu_percent", "System-wide CPU utilization percentage.", metrics["cpu_percent"], ""),
        ("syspulse_memory_total_mb", "Total physical memory in MiB.", memory["total_mb"], ""),
        ("syspulse_memory_used_mb", "Used physical memory in MiB.", memory["used_mb"], ""),
        ("syspulse_memory_percent", "Physical memory utilization percentage.", memory["percent"], ""),
        ("syspulse_disk_root_total_gb", "Total root filesystem size in GiB.", disk_root["total_gb"], ""),
        ("syspulse_disk_root_used_gb", "Used root filesystem space in GiB.", disk_root["used_gb"], ""),
        ("syspulse_disk_root_percent", "Root filesystem utilization percentage.", disk_root["percent"], ""),
        ("syspulse_load_average_1m", "System load average over 1 minute.", load_avg["1m"], ""),
        ("syspulse_load_average_5m", "System load average over 5 minutes.", load_avg["5m"], ""),
        ("syspulse_load_average_15m", "System load average over 15 minutes.", load_avg["15m"], ""),
    ]

    lines: list[str] = []
    for name, help_text, value, labels in gauge_specs:
        lines.extend(_prom_gauge(name, help_text, value, labels))
    return "\n".join(lines) + "\n"
