from __future__ import annotations

import ast
import json
import threading
import xml.etree.ElementTree as ET

import server as srv
from core.generators import (
    export_cases_csv,
    export_cases_xlsx,
    export_html_report,
    export_json_report,
    export_junit_xml,
    generate_playwright_script,
    generate_test_cases,
)
from core.web_scanner import scan_website


def _start_demo_server():
    httpd = srv.create_server("127.0.0.1", 0)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{port}"


def test_real_playwright_web_scan_against_demo_target() -> None:
    httpd, base = _start_demo_server()
    try:
        report = scan_website(
            url=f"{base}/demo-target/",
            max_pages=5,
            timeout_ms=15000,
            run_form_probes=True,
            gate_threshold=90.0,
        )
        assert report["target_type"] == "web"
        assert report["summary"]["pages_scanned"] >= 3
        assert report["summary"]["apis_captured"] >= 2
        assert report["summary"]["apis_failed"] >= 1
        assert report["summary"]["dead_links"] >= 1
        assert report["gate_status"] == "FAIL"

        codes = {d["code"] for d in report["defects"]}
        assert "CONSOLE_ERROR" in codes
        assert "API_HTTP_500" in codes
        assert "DEAD_LINK_404" in codes
        assert "MISSING_CSP" in codes
        assert "IMG_MISSING_ALT" in codes
        assert "INPUT_MISSING_LABEL" in codes

        # Real screenshot captured
        assert any(bool(p.get("screenshot_b64")) for p in report["pages"])

        # Structured cases & runnable Pytest script generation (EN default + ZH)
        cases_en = generate_test_cases(report, lang="en")
        cases_zh = generate_test_cases(report, lang="zh")
        assert len(cases_en) >= 5
        assert len(cases_zh) >= 5
        assert any(c["status"] == "FAIL" for c in cases_en)

        script = generate_playwright_script(report)
        ast.parse(script)  # Must be syntactically valid Python
        assert "test_route_availability_and_zero_runtime_errors" in script

        # Export formats (EN default + ZH compatibility)
        csv_en = export_cases_csv(cases_en, lang="en")
        assert b"Case ID" in csv_en
        csv_zh = export_cases_csv(cases_zh, lang="zh")
        assert "用例编号".encode("utf-8") in csv_zh

        xlsx_en = export_cases_xlsx(cases_en, lang="en")
        assert xlsx_en[:2] == b"PK"
        xlsx_zh = export_cases_xlsx(cases_zh, lang="zh")
        assert xlsx_zh[:2] == b"PK"

        html_en = export_html_report(report, lang="en")
        assert b'<html lang="en">' in html_en
        assert b"data:image/png;base64," in html_en
        html_zh = export_html_report({**report, "test_cases": cases_zh}, lang="zh")
        assert b'<html lang="zh-CN">' in html_zh

        # JUnit XML export must parse cleanly and reflect failures
        junit_bytes = export_junit_xml(report, lang="en")
        root = ET.fromstring(junit_bytes)
        assert root.tag == "testsuites"
        assert int(root.attrib["failures"]) >= 1

        # JSON report omits base64 screenshots by default without mutating input
        json_bytes = export_json_report(report, include_screenshots=False)
        parsed = json.loads(json_bytes.decode("utf-8"))
        assert any(p.get("screenshot_b64") == "[omitted]" for p in parsed["pages"])
        assert any(p.get("screenshot_b64", "").startswith("iVBOR") for p in report["pages"])
    finally:
        httpd.shutdown()
        httpd.server_close()
