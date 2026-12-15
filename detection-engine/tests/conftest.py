import os

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
# Unit defaults must never inherit an operator database or private runtime files.
for name in ("DETECTION_RULE_REVIEW_QUEUE", "DETECTION_PRODUCERS_FILE", "DETECTION_ARCHIVE_DIR"):
    os.environ.pop(name, None)
# Tests drive correlation themselves; a background pass would race them.
os.environ.setdefault("CORRELATION_INTERVAL_SECONDS", "0")
os.environ.setdefault("BANTIS_ALLOW_UNAUTHENTICATED_EVENTS", "true")