"""Structured logging with mandatory secret redaction.

Logs are written to stderr so that machine-readable command output on stdout
is never corrupted. Every formatted record passes through the redaction
filter, including exception text.
"""

from __future__ import annotations

import json
import logging
import sys
from typing import Any

from .util.redact import redact_text

LOGGER_NAME = "pqc_forge"


class RedactingFormatter(logging.Formatter):
    """Text formatter that redacts secrets after formatting."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_text(super().format(record))


class JsonFormatter(logging.Formatter):
    """One JSON object per line, with redaction applied to all string fields."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if hasattr(record, "context") and isinstance(record.context, dict):
            payload["context"] = record.context
        return redact_text(json.dumps(payload, ensure_ascii=False, sort_keys=True))


def configure_logging(*, level: str = "INFO", json_output: bool = False) -> logging.Logger:
    """Configure the package logger and return it.

    Repeated calls replace handlers rather than stacking them, which keeps CLI
    tests deterministic.
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    handler = logging.StreamHandler(stream=sys.stderr)
    if json_output:
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            RedactingFormatter(
                fmt="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
                datefmt="%H:%M:%S",
            )
        )
    logger.addHandler(handler)
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a child logger under the package namespace."""
    if name:
        return logging.getLogger(f"{LOGGER_NAME}.{name}")
    return logging.getLogger(LOGGER_NAME)
