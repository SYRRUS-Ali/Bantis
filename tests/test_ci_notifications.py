"""Exercise the actual workflow curl commands against disposable local HTTP."""

import os
import re
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
COMMANDS = re.findall(r"(?m)^          curl -sS [^\n]*(?:\n            [^\n]*)*", WORKFLOW.read_text())


@pytest.mark.parametrize("command", COMMANDS, ids=["rollback", "pipeline"])
@pytest.mark.parametrize("failure", ["reset", "temporary", "permanent"])
def test_notification_retries_and_reports_exhaustion(command, failure):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            received.append(parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()))
            if failure == "reset" and len(received) == 1:
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return
            status = 503 if failure == "permanent" or (failure == "temporary" and len(received) == 1) else 200
            body = b'{"ok":true}' if status == 200 else b'{"ok":false}'
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    assert len(COMMANDS) == 2
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            local = f"http://127.0.0.1:{server.server_port}/sendMessage"
            script = command.replace("https://api.telegram.org/bot${BOT_TOKEN}/sendMessage", local)
            assert "api.telegram.org" not in script
            result = subprocess.run(
                ["bash", "-e", "-c", script], capture_output=True, text=True, timeout=30,
                env={**os.environ, "BOT_TOKEN": "synthetic-token", "CHAT_ID": "synthetic-chat",
                     "MESSAGE": "Synthetic CI status\nBranch: main"},
            )
        finally:
            server.shutdown()
            thread.join(timeout=5)
    assert all(item["text"] == ["Synthetic CI status\nBranch: main"] for item in received)
    assert all(item["chat_id"] == ["synthetic-chat"] for item in received)
    assert result.stdout == ""
    if failure == "permanent":
        assert result.returncode == 22
        assert len(received) == 4
    else:
        assert result.returncode == 0, result.stderr
        assert len(received) == 2