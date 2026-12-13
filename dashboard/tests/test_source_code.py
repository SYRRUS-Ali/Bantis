import hashlib

import pytest

from bantis_dashboard import source_code
from test_dashboard import login, stack  # noqa: F401 -- shared pytest fixture


@pytest.mark.parametrize("stage", source_code.SOURCES)
def test_authenticated_code_is_an_exact_checkout_excerpt(stack, stage):
    client, _, upstream = stack
    path = f"/api/walkthrough/code/{stage}"
    assert client.get(path).status_code == 401
    login(client)
    upstream["status"] = 503
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["stage"] == stage and data["schema_version"] == 1
    assert len(data["snippets"]) == len(source_code.SOURCES[stage])
    for snippet in data["snippets"]:
        assert snippet["status"] == "available"
        raw = (source_code.ROOT / snippet["path"]).read_bytes()
        lines = raw.decode().splitlines(keepends=True)
        assert snippet["code"] == "".join(lines[snippet["start_line"] - 1:snippet["end_line"]])
        assert snippet["source_sha256"] == hashlib.sha256(raw).hexdigest()
        assert snippet["end_line"] - snippet["start_line"] < source_code.MAX_SNIPPET_LINES
        assert snippet["path"] in {item[0] for item in source_code.SOURCES[stage]}
    assert client.post(path, json={}).status_code == 405


@pytest.mark.parametrize("stage", ["unknown", "%2E%2E%2Fconfig", "events?path=/etc/passwd"])
def test_requests_cannot_select_arbitrary_source_paths(stack, stage):
    client, _, _ = stack
    login(client)
    response = client.get(f"/api/walkthrough/code/{stage}")
    if stage.startswith("events?"):
        assert response.status_code == 200
        assert response.json()["snippets"][0]["path"] == source_code.SOURCES["events"][0][0]
    else:
        assert response.status_code in {404, 422}


def test_nested_decorated_symbol_tracks_source_lines_without_execution(tmp_path, monkeypatch):
    monkeypatch.setattr(source_code, "ROOT", tmp_path)
    path = tmp_path / source_code.SOURCES["analysis"][0][0]
    path.parent.mkdir(parents=True)
    path.write_text('raise RuntimeError("must never execute")\ndef create_app():\n    @route("/analysis")\n    def analysis():\n        return "record"\n')
    snippet, = source_code.stage_code("analysis")["snippets"]
    assert snippet["status"] == "available"
    assert snippet["start_line"] == 3 and snippet["end_line"] == 5
    assert snippet["code"].startswith('    @route("/analysis")')
    path.write_text('\n\n' + path.read_text())
    updated, = source_code.stage_code("analysis")["snippets"]
    assert updated["start_line"] == 5
    assert updated["source_sha256"] != snippet["source_sha256"]


@pytest.mark.parametrize("failure", ["missing", "invalid", "symbol", "large", "symlink", "directory"])
def test_unavailable_source_has_no_fabricated_or_sensitive_content(tmp_path, monkeypatch, failure):
    monkeypatch.setattr(source_code, "ROOT", tmp_path)
    path = tmp_path / source_code.SOURCES["events"][0][0]
    path.parent.mkdir(parents=True)
    if failure == "invalid":
        path.write_text('private_marker = "DO_NOT_EXPOSE"\nsyntax error here')
    elif failure == "symbol":
        path.write_text('private_marker = "DO_NOT_EXPOSE"\n')
    elif failure == "large":
        path.write_bytes(b"x" * (source_code.MAX_SOURCE_BYTES + 1))
    elif failure == "symlink":
        target = tmp_path / "private.py"
        target.write_text('def ingest_event():\n    return "DO_NOT_EXPOSE"\n')
        path.symlink_to(target)
    elif failure == "directory":
        path.mkdir()
    snippet, = source_code.stage_code("events")["snippets"]
    assert snippet["status"] == "unavailable" and snippet["code"] is None
    assert "DO_NOT_EXPOSE" not in str(snippet)
    assert str(tmp_path) not in str(snippet)


def test_long_symbol_is_explicitly_truncated(tmp_path, monkeypatch):
    monkeypatch.setattr(source_code, "ROOT", tmp_path)
    path = tmp_path / source_code.SOURCES["events"][0][0]
    path.parent.mkdir(parents=True)
    path.write_text('def ingest_event():\n' + '    value = 1\n' * 90)
    snippet, = source_code.stage_code("events")["snippets"]
    assert snippet["truncated"] is True
    assert len(snippet["code"].splitlines()) == source_code.MAX_SNIPPET_LINES


def test_missing_excerpt_does_not_hide_other_compliance_source(tmp_path, monkeypatch):
    monkeypatch.setattr(source_code, "ROOT", tmp_path)
    relative = source_code.SOURCES["compliance"][1][0]
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    path.write_text('def compliance_coverage(report):\n    return report\n')
    first, second = source_code.stage_code("compliance")["snippets"]
    assert first["status"] == "unavailable"
    assert second["status"] == "available"