import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

# Host execution locates the repository module; images copy it beside app/.
for parent in Path(__file__).resolve().parents:
    if (parent / 'event_delivery').is_dir():
        sys.path.insert(0, str(parent))
        break
from event_delivery import DeliveryHandlerMixin

_RESERVED_ATTRS = {
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
    "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
    "created", "msecs", "relativeCreated", "thread", "threadName",
    "processName", "process", "message", "taskName",
}


class JSONFormatter(logging.Formatter):
    """Renders each log record as a single JSON line."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        for key, value in record.__dict__.items():
            if key not in _RESERVED_ATTRS:
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str)


class DetectionEngineHandler(DeliveryHandlerMixin, logging.Handler):
    def __init__(self, base_url: str, timeout: float = 2.0) -> None:
        super().__init__()
        self.setup_delivery(base_url)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JSONFormatter())

    root = logging.getLogger()
    handlers = [handler]

    detection_engine_url = os.environ.get("DETECTION_ENGINE_URL")
    if detection_engine_url:
        forwarder = DetectionEngineHandler(detection_engine_url)
        forwarder.setFormatter(JSONFormatter())
        handlers.append(forwarder)

    for previous in root.handlers:
        if isinstance(previous, DetectionEngineHandler):
            previous.close()
    root.handlers = handlers
    root.setLevel(level.upper())

    for name in ("uvicorn", "uvicorn.error"):
        uv_logger = logging.getLogger(name)
        uv_logger.handlers = [handler]
        uv_logger.propagate = False

    logging.getLogger("uvicorn.access").disabled = True