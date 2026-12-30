from __future__ import annotations

import json
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import requests

import cli
import server as srv
from core.storage import ScanStorage
from core.web_scanner import scan_website


def _make_clean_site(captured_headers: list):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            captured_headers.append(
                {
                    "path": self.path,
                    "qa_env": self.headers.get("X-QA-Env"),
                    "qa_secret": self.headers.get("X-Secret-Token"),
                }
            )
            if self.path == "/logout":
                self.send_response(500)
                self.end_headers()
                return
            body = (
                "<!doctype html><html lang='en'><head><title>Clean QA Site</title></head>"
                "<body><h1>Healthy Page</h1><p>Everything renders smoothly.</p>"
                "<a href='/logout'>Sign out</a></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{port}"


def test_custom_headers_redacted_and_exclude_patterns() -> None:
    captured: list = []
    httpd, base = _make_clean_site(captured)
    secret_val = "super-secret-value-999"
    try:
        report = scan_website(
            url=f"{base}/",
            max_pages=4,
            extra_headers={"X-QA-Env": "staging", "X-Secret-Token": secret_val},
            exclude_patterns=["/logout"],
        )
        # Same-origin request received custom headers
        assert any(c["qa_env"] == "staging" and c["qa_secret"] == secret_val for c in captured)
        # Excluded /logout was never visited or flagged as dead link
        assert not any(c["path"] == "/logout" for c in captured)
        assert report["summary"]["skipped_excluded_links"] >= 1
        assert not any(d["code"].startswith("DEAD_LINK_") for d in report["defects"])
        # Raw header value MUST NOT be persisted anywhere in report payload
        serialized = json.dumps(report, ensure_ascii=False)
        assert secret_val not in serialized
        assert report["scan_options"]["extra_header_names"] == ["X-QA-Env", "X-Secret-Token"]
        assert report["scan_options"]["exclude_patterns"] == ["/logout"]
        assert report["gate_status"] == "PASS"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_cli_apk_demo_exit_code_and_artifacts(tmp_path: Path) -> None:
    junit_path = tmp_path / "apk.xml"
    json_path = tmp_path / "apk.json"
    html_path = tmp_path / "apk.html"
    csv_path = tmp_path / "apk.csv"
    xlsx_path = tmp_path / "apk.xlsx"
    pytest_path = tmp_path / "test_apk.py"

    rc = cli.main(
        [
            "apk",
            "--demo",
            "--threshold",
            "90",
            "--lang",
            "en",
            "--junit",
            str(junit_path),
            "--json",
            str(json_path),
            "--html",
            str(html_path),
            "--csv",
            str(csv_path),
            "--xlsx",
            str(xlsx_path),
            "--pytest",
            str(pytest_path),
        ]
    )
    assert rc == 1
    assert ET.fromstring(junit_path.read_bytes()).attrib["failures"] != "0"
    assert json.loads(json_path.read_text("utf-8"))["target_type"] == "apk"
    assert '<html lang="en">' in html_path.read_text("utf-8")
    assert csv_path.read_text("utf-8-sig").startswith("Case ID,")
    assert xlsx_path.read_bytes()[:2] == b"PK"
    assert "test_apk_release_quality_gate" in pytest_path.read_text("utf-8")


def test_cli_web_exit_codes_and_warn_flag(tmp_path: Path) -> None:
    captured: list = []
    clean_httpd, clean_base = _make_clean_site(captured)
    demo_httpd = srv.create_server("127.0.0.1", 0)
    demo_port = demo_httpd.server_address[1]
    t = threading.Thread(target=demo_httpd.serve_forever, daemon=True)
    t.start()
    try:
        # Clean site with excluded /logout -> PASS -> exit 0
        rc_pass = cli.main(["web", f"{clean_base}/", "--exclude", "/logout", "--junit", str(tmp_path / "clean.xml")])
        assert rc_pass == 0
        assert ET.fromstring((tmp_path / "clean.xml").read_bytes()).attrib["failures"] == "0"

        # Demo target with planted 500 API & 404 link -> FAIL -> exit 1
        rc_fail = cli.main(
            [
                "web",
                f"http://127.0.0.1:{demo_port}/demo-target/",
                "--max-pages",
                "4",
                "--junit",
                str(tmp_path / "demo.xml"),
                "--json",
                str(tmp_path / "demo.json"),
            ]
        )
        assert rc_fail == 1
        assert int(ET.fromstring((tmp_path / "demo.xml").read_bytes()).attrib["failures"]) >= 1
        demo_json = json.loads((tmp_path / "demo.json").read_text("utf-8"))
        assert demo_json["gate_status"] == "FAIL"

        # WARN exit code handling with --fail-on-warn
        fake_warn = {
            "run_id": "w1",
            "target_type": "web",
            "target_label": "http://example.local",
            "duration_ms": 100,
            "gate_threshold": 90.0,
            "health_score": 82.0,
            "gate_status": "WARN",
            "dimension_labels": {},
            "dimension_scores": {},
            "summary": {"defect_count": 1, "s1_count": 0, "s2_count": 0, "s3_count": 1, "s4_count": 0},
            "pages": [],
            "defects": [],
        }
        with patch("cli.scan_website", return_value=fake_warn):
            assert cli.main(["web", "http://example.local"]) == 0
            assert cli.main(["web", "http://example.local", "--fail-on-warn"]) == 1
    finally:
        clean_httpd.shutdown()
        clean_httpd.server_close()
        demo_httpd.shutdown()
        demo_httpd.server_close()


def test_server_v110_health_and_bilingual_exports(tmp_path: Path, monkeypatch) -> None:
    tmp_storage = ScanStorage(tmp_path / "v110.db")
    monkeypatch.setattr(srv, "STORAGE", tmp_storage)

    httpd = srv.create_server("127.0.0.1", 0)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        health = requests.get(f"{base}/api/health", timeout=5).json()
        assert health["version"] == "1.1.0"

        r_apk = requests.post(f"{base}/api/scan/demo-apk", json={"gate_threshold": 90}, timeout=15)
        run_id = r_apk.json()["run"]["run_id"]

        # English vs Chinese CSV exports
        csv_en = requests.post(f"{base}/api/runs/{run_id}/export", json={"format": "csv", "lang": "en"}, timeout=10)
        assert csv_en.status_code == 200
        assert b"Case ID" in csv_en.content

        csv_zh = requests.post(f"{base}/api/runs/{run_id}/export", json={"format": "csv", "lang": "zh"}, timeout=10)
        assert csv_zh.status_code == 200
        assert "用例编号".encode("utf-8") in csv_zh.content

        # JUnit XML & JSON exports
        rx_junit = requests.post(f"{base}/api/runs/{run_id}/export", json={"format": "junit", "lang": "en"}, timeout=10)
        assert rx_junit.status_code == 200
        assert ET.fromstring(rx_junit.content).tag == "testsuites"

        rx_json = requests.post(f"{base}/api/runs/{run_id}/export", json={"format": "json"}, timeout=10)
        assert rx_json.status_code == 200
        assert rx_json.json()["run_id"] == run_id

        # Invalid extra_headers type returns 400
        bad = requests.post(f"{base}/api/scan/web", json={"url": f"{base}/demo-target/", "extra_headers": "bad"}, timeout=5)
        assert bad.status_code == 400
    finally:
        httpd.shutdown()
        httpd.server_close()
