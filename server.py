"""AutoQAScan local HTTP server (REST API, built-in QA practice target, static UI)."""

from __future__ import annotations

import argparse
import base64
import json
import mimetypes
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import unquote, urlparse

from core.ai_assistant import ai_deep_qa_analysis
from core.apk_analyzer import analyze_apk_bytes, build_demo_apk_bytes
from core.demo_target import handle_demo_target
from core.generators import (
    export_cases_csv,
    export_cases_xlsx,
    export_html_report,
    export_json_report,
    export_junit_xml,
    generate_playwright_script,
    generate_test_cases,
)
from core.storage import ScanStorage
from core.web_scanner import scan_website

APP_ROOT = Path(__file__).resolve().parent
WEB_DIR = APP_ROOT / "web"
DB_PATH = APP_ROOT / "data" / "autoqascan.db"

STORAGE = ScanStorage(DB_PATH)
MAX_APK_BYTES = 120 * 1024 * 1024  # 120 MB


def _json_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")


class AutoQAScanHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = _json_bytes(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, body: bytes, content_type: str, download_name: str | None = None, extra_headers: Dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if download_name:
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", download_name)
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        if length > int(MAX_APK_BYTES * 1.45):
            raise ValueError("上传数据超过 120MB 上限。")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _serve_static(self, req_path: str) -> None:
        rel = "index.html" if req_path in ("/", "") else req_path.lstrip("/")
        if ".." in rel:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden path"})
            return
        fp = (WEB_DIR / rel).resolve()
        if not str(fp).startswith(str(WEB_DIR.resolve())) or not fp.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
            return
        ctype = mimetypes.guess_type(str(fp))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        self._send_bytes(HTTPStatus.OK, fp.read_bytes(), ctype)

    def _enrich_and_save(self, result: Dict[str, Any]) -> Dict[str, Any]:
        result["test_cases"] = generate_test_cases(result)
        result["pytest_script"] = generate_playwright_script(result)
        result["summary"]["case_count"] = len(result["test_cases"])
        STORAGE.save_run(result)
        return result

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        try:
            if path == "/demo-target" or path.startswith("/demo-target/"):
                sub = path[len("/demo-target"):] or "/"
                code, ctype, body, hdrs = handle_demo_target(sub)
                self._send_bytes(code, body, ctype, extra_headers=hdrs)
                return

            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "service": "AutoQAScan", "version": "1.1.0"})
                return

            if path == "/api/runs":
                self._send_json(HTTPStatus.OK, {"ok": True, "runs": STORAGE.list_runs(50)})
                return

            m_run = re.fullmatch(r"/api/runs/([a-zA-Z0-9_-]+)", path)
            if m_run:
                run = STORAGE.get_run(m_run.group(1))
                if not run:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "扫描记录不存在。"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "run": run})
                return

            if path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
                return
            self._serve_static(path)
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        m_run = re.fullmatch(r"/api/runs/([a-zA-Z0-9_-]+)", path)
        if not m_run:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
            return
        deleted = STORAGE.delete_run(m_run.group(1))
        self._send_json(HTTPStatus.OK if deleted else HTTPStatus.NOT_FOUND, {"ok": deleted})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        try:
            if path == "/api/scan/web":
                body = self._read_json()
                url = str(body.get("url") or "").strip()
                max_pages = int(body.get("max_pages") or 5)
                run_form_probes = bool(body.get("run_form_probes", True))
                gate_threshold = float(body.get("gate_threshold") or 90.0)
                raw_headers = body.get("extra_headers")
                if raw_headers is not None and not isinstance(raw_headers, dict):
                    raise ValueError("extra_headers must be a JSON object.")
                raw_excludes = body.get("exclude_patterns")
                if raw_excludes is not None and not isinstance(raw_excludes, list):
                    raise ValueError("exclude_patterns must be a JSON array.")
                result = scan_website(
                    url=url,
                    max_pages=max_pages,
                    run_form_probes=run_form_probes,
                    gate_threshold=gate_threshold,
                    extra_headers=raw_headers,
                    exclude_patterns=raw_excludes,
                )
                result = self._enrich_and_save(result)
                self._send_json(HTTPStatus.OK, {"ok": True, "run": result})
                return

            if path == "/api/scan/apk":
                body = self._read_json()
                filename = str(body.get("filename") or "app.apk")
                b64 = str(body.get("content_base64") or "")
                gate_threshold = float(body.get("gate_threshold") or 90.0)
                if not b64:
                    raise ValueError("缺少 APK 文件内容。")
                if "," in b64 and b64.startswith("data:"):
                    b64 = b64.split(",", 1)[1]
                raw = base64.b64decode(b64)
                if len(raw) > MAX_APK_BYTES:
                    raise ValueError("APK 文件超过 120MB 限制。")
                result = analyze_apk_bytes(raw, filename=filename, gate_threshold=gate_threshold)
                result = self._enrich_and_save(result)
                self._send_json(HTTPStatus.OK, {"ok": True, "run": result})
                return

            if path == "/api/scan/demo-apk":
                body = self._read_json()
                gate_threshold = float(body.get("gate_threshold") or 90.0)
                raw = build_demo_apk_bytes()
                result = analyze_apk_bytes(raw, filename="demo_shop_v2.1.apk", gate_threshold=gate_threshold)
                result = self._enrich_and_save(result)
                self._send_json(HTTPStatus.OK, {"ok": True, "run": result})
                return

            if path == "/api/runs/diff":
                body = self._read_json()
                diff = STORAGE.diff_runs(str(body.get("base_run_id") or ""), str(body.get("target_run_id") or ""))
                self._send_json(HTTPStatus.OK, {"ok": True, "diff": diff})
                return

            m_exp = re.fullmatch(r"/api/runs/([a-zA-Z0-9_-]+)/export", path)
            if m_exp:
                run = STORAGE.get_run(m_exp.group(1))
                if not run:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "扫描记录不存在。"})
                    return
                body = self._read_json()
                fmt = str(body.get("format") or "html").lower()
                lang = "zh" if str(body.get("lang") or "en").strip().lower().startswith("zh") else "en"
                cases = generate_test_cases(run, lang=lang)
                if fmt == "xlsx":
                    self._send_bytes(
                        HTTPStatus.OK,
                        export_cases_xlsx(cases, lang=lang),
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        f"{run['run_id']}_cases.xlsx",
                    )
                elif fmt == "csv":
                    self._send_bytes(HTTPStatus.OK, export_cases_csv(cases, lang=lang), "text/csv; charset=utf-8", f"{run['run_id']}_cases.csv")
                elif fmt == "pytest":
                    script = run.get("pytest_script") or generate_playwright_script(run)
                    self._send_bytes(HTTPStatus.OK, script.encode("utf-8"), "text/x-python; charset=utf-8", f"test_{run['run_id']}.py")
                elif fmt == "junit":
                    self._send_bytes(HTTPStatus.OK, export_junit_xml(run, lang=lang), "application/xml; charset=utf-8", f"{run['run_id']}_junit.xml")
                elif fmt == "json":
                    self._send_bytes(HTTPStatus.OK, export_json_report(run, include_screenshots=False), "application/json; charset=utf-8", f"{run['run_id']}_report.json")
                else:
                    self._send_bytes(HTTPStatus.OK, export_html_report(run, lang=lang), "text/html; charset=utf-8", f"{run['run_id']}_report.html")
                return

            m_ai = re.fullmatch(r"/api/runs/([a-zA-Z0-9_-]+)/ai-analyze", path)
            if m_ai:
                run = STORAGE.get_run(m_ai.group(1))
                if not run:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "扫描记录不存在。"})
                    return
                body = self._read_json()
                res = ai_deep_qa_analysis(
                    scan_result=run,
                    api_key=str(body.get("api_key") or ""),
                    base_url=str(body.get("base_url") or "https://api.deepseek.com/v1"),
                    model=str(body.get("model") or "deepseek-chat"),
                )
                self._send_json(HTTPStatus.OK, res)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})
        except FileNotFoundError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})


def create_server(host: str = "127.0.0.1", port: int = 8790) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), AutoQAScanHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="AutoQAScan local server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8790")))
    args = parser.parse_args()
    server = create_server(args.host, args.port)
    print(f"AutoQAScan server running at http://{args.host}:{args.port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
