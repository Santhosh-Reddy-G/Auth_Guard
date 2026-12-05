"""Small timing spans for the run manifest. One JSON line per test, secrets redacted."""

from __future__ import annotations

import json
import logging
import time
from contextlib import contextmanager
from typing import Any, Iterator

from authguard.redact import redact_text


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_text(str(record.msg))
        if record.args:
            record.args = tuple(redact_text(str(arg)) for arg in record.args)
        return True


def get_logger() -> logging.Logger:
    logger = logging.getLogger("authguard")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.addFilter(RedactFilter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def log_event(event: str, **fields: Any) -> None:
    payload = {"event": event, **fields}
    get_logger().info(json.dumps(payload, default=str, ensure_ascii=True))


@contextmanager
def span(name: str, **fields: Any) -> Iterator[dict[str, Any]]:
    started = time.perf_counter()
    record: dict[str, Any] = {"span": name, **fields}
    try:
        yield record
    finally:
        record["duration_ms"] = round((time.perf_counter() - started) * 1000, 2)
        log_event("span", **record)
