from __future__ import annotations

import ast
import threading

import server as srv
from core.generators import (
    export_cases_csv,
    export_cases_xlsx,
    export_html_report,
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

        # Structured cases & runnable Pytest script generation
        cases = generate_test_cases(report)
        assert len(cases) >= 5
        assert any(c["status"] == "FAIL" for c in cases)

        script = generate_playwright_script(report)
        ast.parse(script)  # Must be syntactically valid Python
        assert "test_route_availability_and_zero_runtime_errors" in script

        # Export formats
        csv_bytes = export_cases_csv(cases)
        assert "用例编号".encode("utf-8") in csv_bytes
        xlsx_bytes = export_cases_xlsx(cases)
        assert xlsx_bytes[:2] == b"PK"
        html_bytes = export_html_report({**report, "test_cases": cases})
        assert "data:image/png;base64,".encode("utf-8") in html_bytes
    finally:
        httpd.shutdown()
        httpd.server_close()
