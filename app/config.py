"""Configuration loading and validation for syspulse."""

from __future__ import annotations

import os
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass

_ENV_PATTERN = re.compile(r"\A[A-Za-z0-9._-]{1,32}\Z")
_VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
_CONTROL_CHARS = ("\r", "\n", "\0")


def _parse_int_env(raw: str | None, default: int, var_name: str, rule: str) -> int:
    """Parse an optional integer environment variable with clear error messages."""
    if raw is None:
        return default
    stripped = raw.strip()
    if not stripped:
        return default
    try:
        return int(stripped)
    except ValueError as exc:
        raise ValueError(f"{var_name} must be {rule}") from exc


@dataclass(frozen=True)
class Settings:
    """Immutable application settings validated at construction time."""

    host: str = "0.0.0.0"
    port: int = 8000
    env: str = "dev"
    node_label: str = ""
    refresh_sec: int = 5
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        if not isinstance(self.host, str):
            raise TypeError("SYSPULSE_HOST must be a string")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in self.host):
            raise ValueError("SYSPULSE_HOST must not contain control characters")
        host = self.host.strip() or "0.0.0.0"
        if any(ch.isspace() for ch in host):
            raise ValueError("SYSPULSE_HOST must not contain whitespace")

        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise ValueError("SYSPULSE_PORT must be an integer between 1 and 65535")

        if not isinstance(self.env, str):
            raise TypeError("SYSPULSE_ENV must be a string")
        env = self.env.strip() or "dev"
        if not _ENV_PATTERN.fullmatch(env):
            raise ValueError("SYSPULSE_ENV must match ^[A-Za-z0-9._-]{1,32}$")

        if not isinstance(self.node_label, str):
            raise TypeError("SYSPULSE_NODE_LABEL must be a string")
        if any(ch in self.node_label for ch in _CONTROL_CHARS):
            raise ValueError("SYSPULSE_NODE_LABEL must not contain control characters (\\r, \\n, \\0)")
        node_label = self.node_label.strip() or socket.gethostname()
        if len(node_label) > 128:
            raise ValueError("SYSPULSE_NODE_LABEL must be at most 128 characters")

        if isinstance(self.refresh_sec, bool) or not isinstance(self.refresh_sec, int) or self.refresh_sec < 1:
            raise ValueError("SYSPULSE_REFRESH_SEC must be an integer >= 1")

        if not isinstance(self.log_level, str):
            raise TypeError("SYSPULSE_LOG_LEVEL must be a string")
        log_level = self.log_level.strip().upper()
        if log_level not in _VALID_LOG_LEVELS:
            allowed = ", ".join(sorted(_VALID_LOG_LEVELS))
            raise ValueError(f"SYSPULSE_LOG_LEVEL must be one of: {allowed}")

        object.__setattr__(self, "host", host)
        object.__setattr__(self, "env", env)
        object.__setattr__(self, "node_label", node_label)
        object.__setattr__(self, "log_level", log_level)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Build validated Settings from a mapping of environment variables."""
        source = os.environ if environ is None else environ

        host = source.get("SYSPULSE_HOST", "0.0.0.0")
        port = _parse_int_env(
            source.get("SYSPULSE_PORT"),
            default=8000,
            var_name="SYSPULSE_PORT",
            rule="an integer between 1 and 65535",
        )
        env = source.get("SYSPULSE_ENV", "dev")
        node_label = source.get("SYSPULSE_NODE_LABEL", "")
        refresh_sec = _parse_int_env(
            source.get("SYSPULSE_REFRESH_SEC"),
            default=5,
            var_name="SYSPULSE_REFRESH_SEC",
            rule="an integer >= 1",
        )
        raw_log_level = source.get("SYSPULSE_LOG_LEVEL")
        log_level = "INFO" if raw_log_level is None or not raw_log_level.strip() else raw_log_level

        return cls(
            host=host,
            port=port,
            env=env,
            node_label=node_label,
            refresh_sec=refresh_sec,
            log_level=log_level,
        )


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Load and validate application settings from environment variables."""
    return Settings.from_env(environ)
