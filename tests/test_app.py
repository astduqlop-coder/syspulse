"""Unit and integration tests for syspulse."""

from __future__ import annotations

import logging
import platform
import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import __version__
from app.config import Settings
from app.main import create_app
from app.metrics import collect_metrics, format_prometheus_metrics, read_os_pretty_name


def test_health_endpoint() -> None:
    settings = Settings(env="staging", node_label="test-node")
    client = TestClient(create_app(settings))

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "syspulse",
        "env": "staging",
        "version": __version__,
    }


def test_api_metrics_structure_and_os_release_fallback(tmp_path: Path) -> None:
    settings = Settings(node_label="lab-node-01")
    client = TestClient(create_app(settings))

    response = client.get("/api/metrics")
    assert response.status_code == 200
    payload = response.json()

    expected_keys = {
        "hostname",
        "node_label",
        "os_pretty_name",
        "kernel",
        "arch",
        "uptime_seconds",
        "cpu_percent",
        "memory",
        "disk_root",
        "load_avg",
        "timestamp_utc",
    }
    assert expected_keys.issubset(payload.keys())
    assert payload["node_label"] == "lab-node-01"
    assert isinstance(payload["uptime_seconds"], int)
    assert payload["uptime_seconds"] >= 0
    assert {"total_mb", "used_mb", "percent"} == set(payload["memory"].keys())
    assert {"total_gb", "used_gb", "percent"} == set(payload["disk_root"].keys())
    assert {"1m", "5m", "15m"} == set(payload["load_avg"].keys())
    assert payload["timestamp_utc"].endswith("Z")

    missing_os_release = tmp_path / "does-not-exist"
    fallback_metrics = collect_metrics(settings, os_release_path=missing_os_release)
    assert isinstance(fallback_metrics["os_pretty_name"], str)
    assert len(fallback_metrics["os_pretty_name"]) > 0

    name_version_file = tmp_path / "os-release"
    name_version_file.write_text('NAME="Rocky Linux"\nVERSION="10.3"\n', encoding="utf-8")
    assert read_os_pretty_name(name_version_file) == "Rocky Linux 10.3"


def test_prometheus_metrics_endpoint_and_escaping() -> None:
    settings = Settings(node_label='node-"alpha"\\beta')
    client = TestClient(create_app(settings))

    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")

    body = response.text
    assert body.endswith("\n")
    for metric_name in (
        "syspulse_node_info",
        "syspulse_uptime_seconds",
        "syspulse_cpu_percent",
        "syspulse_memory_total_mb",
        "syspulse_memory_used_mb",
        "syspulse_memory_percent",
        "syspulse_disk_root_total_gb",
        "syspulse_disk_root_used_gb",
        "syspulse_disk_root_percent",
        "syspulse_load_average_1m",
        "syspulse_load_average_5m",
        "syspulse_load_average_15m",
    ):
        assert f"# HELP {metric_name} " in body
        assert f"# TYPE {metric_name} gauge" in body

    assert r'node_label="node-\"alpha\"\\beta"' in body

    escaped = format_prometheus_metrics(
        {
            "hostname": 'host\n"1"\\',
            "node_label": "lbl",
            "os_pretty_name": "Linux",
            "arch": "x86_64",
            "uptime_seconds": 10,
            "cpu_percent": 1.0,
            "memory": {"total_mb": 100.0, "used_mb": 50.0, "percent": 50.0},
            "disk_root": {"total_gb": 20.0, "used_gb": 5.0, "percent": 25.0},
            "load_avg": {"1m": 0.1, "5m": 0.2, "15m": 0.3},
        }
    )
    assert r'hostname="host\n\"1\"\\"' in escaped


def test_dashboard_html_security_and_escaping() -> None:
    dangerous_label = '<script>alert("xss")</script>&\''
    settings = Settings(node_label=dangerous_label, refresh_sec=12)
    client = TestClient(create_app(settings))

    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    csp = response.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "base-uri 'none'" in csp
    assert "form-action 'none'" in csp
    assert "frame-ancestors 'none'" in csp

    html_text = response.text
    assert "fetch('/api/metrics'" in html_text
    assert 'data-refresh-sec="12"' in html_text
    assert "http://" not in html_text
    assert "https://" not in html_text
    assert "innerHTML" not in html_text
    assert "outerHTML" not in html_text
    assert "document.write" not in html_text
    assert "<script>alert" not in html_text
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&amp;&#x27;" in html_text


def test_settings_from_env_defaults_and_normalization() -> None:
    defaults = Settings.from_env({})
    assert defaults.host == "0.0.0.0"
    assert defaults.port == 8000
    assert defaults.env == "dev"
    assert defaults.node_label == socket.gethostname()
    assert defaults.refresh_sec == 5
    assert defaults.log_level == "INFO"

    empty_label = Settings.from_env({"SYSPULSE_NODE_LABEL": "   ", "SYSPULSE_LOG_LEVEL": "debug"})
    assert empty_label.node_label == socket.gethostname()
    assert empty_label.log_level == "DEBUG"


@pytest.mark.parametrize("bad_port", ["0", "65536", "-1", "abc"])
def test_settings_invalid_port(bad_port: str) -> None:
    with pytest.raises(ValueError, match="SYSPULSE_PORT"):
        Settings.from_env({"SYSPULSE_PORT": bad_port})


@pytest.mark.parametrize("bad_refresh", ["0", "-3", "bad"])
def test_settings_invalid_refresh_sec(bad_refresh: str) -> None:
    with pytest.raises(ValueError, match="SYSPULSE_REFRESH_SEC"):
        Settings.from_env({"SYSPULSE_REFRESH_SEC": bad_refresh})


def test_settings_invalid_log_level_and_env_and_node_label() -> None:
    with pytest.raises(ValueError, match="SYSPULSE_LOG_LEVEL"):
        Settings.from_env({"SYSPULSE_LOG_LEVEL": "TRACE"})

    with pytest.raises(ValueError, match="SYSPULSE_ENV"):
        Settings.from_env({"SYSPULSE_ENV": "prod;rm"})

    with pytest.raises(ValueError, match="SYSPULSE_NODE_LABEL"):
        Settings.from_env({"SYSPULSE_NODE_LABEL": "bad\nlabel"})

    with pytest.raises(ValueError, match="SYSPULSE_NODE_LABEL"):
        Settings.from_env({"SYSPULSE_NODE_LABEL": "x" * 129})


@pytest.mark.parametrize(
    "bad_host",
    ["127.0.0.1\r", "127.0.0.1\n", "127.0.0.1\0", "127.0.0.1\x1f", "0.0.0.0 bad"],
)
def test_settings_invalid_host(bad_host: str) -> None:
    with pytest.raises(ValueError, match="SYSPULSE_HOST"):
        Settings.from_env({"SYSPULSE_HOST": bad_host})


def test_read_os_pretty_name_precedence(tmp_path: Path) -> None:
    host_file = tmp_path / "host-os-release"
    container_file = tmp_path / "container-os-release"

    host_file.write_text('PRETTY_NAME="Ubuntu 26.04.1 LTS"\n', encoding="utf-8")
    container_file.write_text('PRETTY_NAME="Alpine Linux v3.21"\n', encoding="utf-8")
    assert (
        read_os_pretty_name(os_release_paths=(host_file, container_file))
        == "Ubuntu 26.04.1 LTS"
    )

    host_file.unlink()
    assert (
        read_os_pretty_name(os_release_paths=(host_file, container_file))
        == "Alpine Linux v3.21"
    )

    container_file.unlink()
    assert (
        read_os_pretty_name(os_release_paths=(host_file, container_file))
        == f"{platform.system()} {platform.release()}"
    )


def test_create_app_no_duplicate_handlers_and_docs_disabled() -> None:
    create_app(Settings(log_level="INFO"))
    create_app(Settings(log_level="DEBUG"))

    logger = logging.getLogger("syspulse")
    syspulse_handlers = [h for h in logger.handlers if getattr(h, "_syspulse_handler", False)]
    assert len(syspulse_handlers) == 1
    assert logger.level == logging.DEBUG

    client = TestClient(create_app(Settings()))
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404
