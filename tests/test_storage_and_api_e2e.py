from __future__ import annotations

import threading
from pathlib import Path
from unittest.mock import patch

import requests

import server as srv
from core.storage import ScanStorage


def test_storage_persistence_and_regression_diff(tmp_path: Path) -> None:
    st = ScanStorage(tmp_path / "runs.db")
    base_run = {
        "run_id": "r1",
        "target_type": "web",
        "target_label": "http://example.local",
        "created_at": "2026-12-29T01:00:00Z",
        "gate_threshold": 90.0,
        "health_score": 60.0,
        "gate_status": "FAIL",
        "duration_ms": 1200,
        "summary": {"defect_count": 2},
        "defects": [
            {"fingerprint": "fp_fixed", "title": "Old dead link"},
            {"fingerprint": "fp_same", "title": "Missing CSP"},
        ],
    }
    target_run = {
        "run_id": "r2",
        "target_type": "web",
        "target_label": "http://example.local",
        "created_at": "2026-12-29T02:00:00Z",
        "gate_threshold": 90.0,
        "health_score": 78.0,
        "gate_status": "WARN",
        "duration_ms": 1100,
        "summary": {"defect_count": 2},
        "defects": [
            {"fingerprint": "fp_same", "title": "Missing CSP"},
            {"fingerprint": "fp_new", "title": "New console error"},
        ],
    }
    st.save_run(base_run)
    st.save_run(target_run)

    diff = st.diff_runs("r1", "r2")
    assert diff["score_delta"] == 18.0
    assert diff["gate_transition"] == "FAIL -> WARN"
    assert [d["fingerprint"] for d in diff["fixed_defects"]] == ["fp_fixed"]
    assert [d["fingerprint"] for d in diff["new_defects"]] == ["fp_new"]
    assert [d["fingerprint"] for d in diff["persistent_defects"]] == ["fp_same"]


def test_server_api_full_lifecycle(tmp_path: Path, monkeypatch) -> None:
    tmp_storage = ScanStorage(tmp_path / "api_runs.db")
    monkeypatch.setattr(srv, "STORAGE", tmp_storage)

    httpd = srv.create_server("127.0.0.1", 0)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        assert requests.get(f"{base}/api/health", timeout=5).status_code == 200

        # 1. Demo APK scan
        r_apk = requests.post(f"{base}/api/scan/demo-apk", json={"gate_threshold": 90}, timeout=15)
        assert r_apk.status_code == 200
        apk_run = r_apk.json()["run"]
        apk_id = apk_run["run_id"]
        assert apk_run["summary"]["package"] == "com.demo.shopapp"

        # 2. Real Web scan against built-in /demo-target/
        r_web = requests.post(
            f"{base}/api/scan/web",
            json={"url": f"{base}/demo-target/", "max_pages": 4, "gate_threshold": 90},
            timeout=60,
        )
        assert r_web.status_code == 200
        web_run = r_web.json()["run"]
        web_id = web_run["run_id"]
        assert web_run["summary"]["pages_scanned"] >= 3

        # 3. History list & Diff
        r_list = requests.get(f"{base}/api/runs", timeout=5)
        assert len(r_list.json()["runs"]) == 2
        r_diff = requests.post(f"{base}/api/runs/diff", json={"base_run_id": apk_id, "target_run_id": web_id}, timeout=5)
        assert r_diff.status_code == 200

        # 4. Exports (xlsx, csv, pytest, html)
        for fmt in ("xlsx", "csv", "pytest", "html"):
            rx = requests.post(f"{base}/api/runs/{web_id}/export", json={"format": fmt}, timeout=10)
            assert rx.status_code == 200
            assert len(rx.content) > 100

        # 5. Mocked AI deep QA analysis
        with patch("core.ai_assistant._call_llm", return_value="## 测试结论\n建议修复 S1 后发版"):
            r_ai = requests.post(
                f"{base}/api/runs/{web_id}/ai-analyze",
                json={"api_key": "sk-mock", "base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat"},
                timeout=10,
            )
            assert r_ai.status_code == 200
            assert "建议修复" in r_ai.json()["report_markdown"]

        # 6. Delete run
        assert requests.delete(f"{base}/api/runs/{apk_id}", timeout=5).status_code == 200
    finally:
        httpd.shutdown()
        httpd.server_close()
