from __future__ import annotations

import json
import logging
import random
import time
from collections.abc import Callable, Iterator, Sequence
from datetime import datetime, timezone
from typing import Any, TypeVar

from models import RetryConfig

T = TypeVar("T")

TRANSIENT_ERROR_CODES = {
    "InternalServerException",
    "RequestLimitExceeded",
    "ServiceUnavailable",
    "ServiceUnavailableException",
    "SlowDown",
    "ThrottledException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        context = getattr(record, "context", None)
        if context:
            payload["context"] = context
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)


def chunks(items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    if size < 1:
        raise ValueError("chunk_size deve ser maior que zero")
    for start in range(0, len(items), size):
        yield items[start : start + size]


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_transient(error: Exception) -> bool:
    # Import tardio mantém as regras puras testáveis sem carregar o SDK.
    from botocore.exceptions import BotoCoreError, ClientError, ConnectionClosedError, EndpointConnectionError

    if isinstance(error, (ConnectionClosedError, EndpointConnectionError)):
        return True
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")
        status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        return code in TRANSIENT_ERROR_CODES or status in {429, 500, 502, 503, 504}
    return isinstance(error, BotoCoreError)


def call_with_retry(
    operation: Callable[[], T],
    config: RetryConfig,
    operation_name: str,
    logger: logging.Logger,
) -> T:
    for attempt in range(config.max_retries + 1):
        try:
            return operation()
        except Exception as error:
            if attempt >= config.max_retries or not is_transient(error):
                raise
            delay = min(config.max_delay_seconds, config.base_delay_seconds * (2**attempt))
            delay += random.uniform(0, config.jitter_seconds)
            logger.warning(
                "Falha transitória; nova tentativa agendada",
                extra={"context": {"operation": operation_name, "retry": attempt + 1, "delay": round(delay, 3)}},
            )
            time.sleep(delay)
    raise RuntimeError("Estado de retry inalcançável")
