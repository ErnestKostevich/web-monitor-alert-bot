"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv_if_present(env_path: str = ".env") -> None:
    path = Path(env_path)
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(raw: str | None, default: int, minimum: int = 1) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Expected integer, got {raw!r}") from exc
    return max(minimum, value)


def _parse_id_set(raw: str | None) -> frozenset[int]:
    if not raw or not raw.strip():
        return frozenset()
    ids: set[int] = set()
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned:
            ids.add(int(cleaned))
    return frozenset(ids)


@dataclass(frozen=True, slots=True)
class Settings:
    bot_token: str
    admin_user_ids: frozenset[int] = frozenset()
    db_path: str = "data/monitor.db"
    default_interval_sec: int = 300
    min_interval_sec: int = 30
    default_cooldown_sec: int = 600
    http_timeout_sec: int = 15
    max_response_bytes: int = 2_000_000
    max_watches_per_user: int = 25
    allow_private_networks: bool = False
    poll_tick_sec: int = 10
    max_backoff_sec: int = 3600
    max_concurrency: int = 5
    user_agent: str = "WebMonitorAlertBot/1.0 (+https://t.me)"
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env_path: str = ".env", require_token: bool = True) -> "Settings":
        _load_dotenv_if_present(env_path)
        token = os.getenv("BOT_TOKEN", "").strip()
        if require_token and not token:
            raise ValueError("BOT_TOKEN environment variable is required.")
        return cls(
            bot_token=token,
            admin_user_ids=_parse_id_set(os.getenv("ADMIN_USER_IDS")),
            db_path=os.getenv("DB_PATH", "data/monitor.db").strip() or "data/monitor.db",
            default_interval_sec=_parse_int(os.getenv("DEFAULT_INTERVAL_SEC"), 300, minimum=30),
            min_interval_sec=_parse_int(os.getenv("MIN_INTERVAL_SEC"), 30, minimum=10),
            default_cooldown_sec=_parse_int(os.getenv("DEFAULT_COOLDOWN_SEC"), 600, minimum=0),
            http_timeout_sec=_parse_int(os.getenv("HTTP_TIMEOUT_SEC"), 15, minimum=3),
            max_response_bytes=_parse_int(os.getenv("MAX_RESPONSE_BYTES"), 2_000_000, minimum=10_000),
            max_watches_per_user=_parse_int(os.getenv("MAX_WATCHES_PER_USER"), 25, minimum=1),
            allow_private_networks=_parse_bool(os.getenv("ALLOW_PRIVATE_NETWORKS"), False),
            poll_tick_sec=_parse_int(os.getenv("POLL_TICK_SEC"), 10, minimum=2),
            max_backoff_sec=_parse_int(os.getenv("MAX_BACKOFF_SEC"), 3600, minimum=60),
            max_concurrency=_parse_int(os.getenv("MAX_CONCURRENCY"), 5, minimum=1),
            user_agent=os.getenv("HTTP_USER_AGENT", "WebMonitorAlertBot/1.0 (+https://t.me)").strip(),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO",
        )
