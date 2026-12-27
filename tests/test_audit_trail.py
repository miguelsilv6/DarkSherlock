"""O audit trail é só de acréscimo e uma falha de escrita não passa despercebida."""

from pathlib import Path

import audit


def test_appends_and_reports_success(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "_LOG_DIR", tmp_path)
    monkeypatch.setattr(audit, "_LOG_FILE", tmp_path / "audit.jsonl")
    assert audit.log_investigation({"audit_id": "1"}) and audit.log_investigation({"audit_id": "2"})
    assert [e["audit_id"] for e in audit.load_audit_log()] == ["1", "2"]


def test_write_failure_is_reported(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(audit, "_LOG_DIR", tmp_path)
    monkeypatch.setattr(audit, "_LOG_FILE", tmp_path)  # uma pasta: não se consegue escrever
    assert audit.log_investigation({"audit_id": "1"}) is False
    assert "audit trail" in caplog.text


def test_debug_page_cannot_clear_the_audit_trail():
    page = next(Path(__file__).parent.parent.glob("pages/4_*Debug.py")).read_text(encoding="utf-8")
    assert "_AUDIT_LOG.write_text" not in page and "_AUDIT_LOG.unlink" not in page
