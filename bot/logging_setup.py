"""Logging configuration with automatic secret and bot-token redaction."""

from __future__ import annotations

import logging
import re
from typing import Iterable

_TELEGRAM_TOKEN_RE = re.compile(r"(?:bot)?\d{6,12}:[A-Za-z0-9_-]{20,}")


class TokenRedactingFilter(logging.Filter):
    """Redacts Telegram bot tokens and configured secret values from log records."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = tuple(s for s in secrets if s)

    def redact(self, text: str) -> str:
        result = _TELEGRAM_TOKEN_RE.sub("[REDACTED_TOKEN]", text)
        for secret in self._secrets:
            if secret in result:
                result = result.replace(secret, "[REDACTED]")
        return result

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.redact(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: self.redact(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    self.redact(a) if isinstance(a, str) else a
                    for a in record.args
                )
        return True


def setup_logging(level: str = "INFO", secrets: Iterable[str] = ()) -> None:
    """Configure root logging with token redaction enabled."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
    )
    redactor = TokenRedactingFilter(secrets=secrets)
    handler.addFilter(redactor)

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(numeric_level)
    root.addHandler(handler)
