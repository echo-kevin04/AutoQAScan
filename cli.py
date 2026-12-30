"""Headless CI/CD CLI entrypoint for AutoQAScan (Web & APK quality gate)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional

from core.apk_analyzer import analyze_apk_bytes, build_demo_apk_bytes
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


def _parse_headers(raw_headers: Optional[List[str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for item in raw_headers or []:
        if ":" not in item:
            raise ValueError(f"Invalid header format (expected 'Key: Value'): {item}")
        key, val = item.split(":", 1)
        k = key.strip()
        v = val.strip()
        if not k:
            raise ValueError(f"Empty header name in: {item}")
        headers[k] = v
    return headers


def _write_bytes(path_str: str, content: bytes) -> Path:
    dest = Path(path_str)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(content)
    return dest


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--threshold", type=float, default=90.0, help="Quality gate threshold score (default: 90.0)")
    p.add_argument("--fail-on-warn", action="store_true", help="Exit with code 1 when gate status is WARN")
    p.add_argument("--lang", choices=("en", "zh"), default="en", help="Report and test-case language (default: en)")
    p.add_argument("--junit", help="Write JUnit XML report to path")
    p.add_argument("--json", dest="json_out", help="Write JSON report to path (screenshots omitted)")
    p.add_argument("--html", help="Write standalone HTML report to path")
    p.add_argument("--xlsx", help="Write Excel test cases to path")
    p.add_argument("--csv", help="Write CSV test cases to path")
    p.add_argument("--pytest", help="Write runnable Pytest/Playwright script to path")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autoqascan",
        description="Headless Web & APK QA quality-gate scanner for CI/CD pipelines.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_web = sub.add_parser("web", help="Run headless Playwright Web QA inspection")
    p_web.add_argument("url", help="Target http:// or https:// URL")
    p_web.add_argument("--max-pages", type=int, default=5, help="Max same-origin pages to crawl (1-12, default: 5)")
    p_web.add_argument("--timeout-ms", type=int, default=15000, help="Navigation timeout in ms (default: 15000)")
    p_web.add_argument("--no-form-probes", action="store_true", help="Disable non-destructive GET form boundary probes")
    p_web.add_argument("--header", action="append", default=[], help="Custom HTTP header 'Key: Value' (repeatable, same-origin only)")
    p_web.add_argument("--exclude", action="append", default=[], help="URL substring or glob pattern to exclude (repeatable)")
    _add_common_args(p_web)

    p_apk = sub.add_parser("apk", help="Run zero-adb static Android APK audit")
    p_apk.add_argument("apk_path", nargs="?", help="Path to local .apk file")
    p_apk.add_argument("--demo", action="store_true", help="Scan built-in synthetic demo APK")
    _add_common_args(p_apk)

    return parser


def _write_artifacts(result: Dict, args: argparse.Namespace) -> List[str]:
    written: List[str] = []
    cases = result["test_cases"]
    if args.junit:
        written.append(str(_write_bytes(args.junit, export_junit_xml(result, lang=args.lang))))
    if args.json_out:
        written.append(str(_write_bytes(args.json_out, export_json_report(result, include_screenshots=False))))
    if args.html:
        written.append(str(_write_bytes(args.html, export_html_report(result, lang=args.lang))))
    if args.xlsx:
        written.append(str(_write_bytes(args.xlsx, export_cases_xlsx(cases, lang=args.lang))))
    if args.csv:
        written.append(str(_write_bytes(args.csv, export_cases_csv(cases, lang=args.lang))))
    if args.pytest:
        written.append(str(_write_bytes(args.pytest, result["pytest_script"].encode("utf-8"))))
    return written


def _exit_code_for_gate(gate_status: str, fail_on_warn: bool) -> int:
    if gate_status == "PASS":
        return 0
    if gate_status == "WARN":
        return 1 if fail_on_warn else 0
    return 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2

    try:
        if args.command == "web":
            headers = _parse_headers(args.header)
            result = scan_website(
                url=args.url,
                max_pages=args.max_pages,
                timeout_ms=args.timeout_ms,
                run_form_probes=not args.no_form_probes,
                gate_threshold=args.threshold,
                extra_headers=headers or None,
                exclude_patterns=args.exclude or None,
            )
        elif args.command == "apk":
            if args.demo:
                raw = build_demo_apk_bytes()
                result = analyze_apk_bytes(raw, filename="demo_shop_v2.1.apk", gate_threshold=args.threshold)
            elif args.apk_path:
                apk_file = Path(args.apk_path)
                if not apk_file.is_file():
                    print(f"Error: APK file not found: {apk_file}", file=sys.stderr)
                    return 2
                result = analyze_apk_bytes(apk_file.read_bytes(), filename=apk_file.name, gate_threshold=args.threshold)
            else:
                print("Error: Provide an APK path or pass --demo.", file=sys.stderr)
                return 2
        else:
            print(f"Error: Unknown command: {args.command}", file=sys.stderr)
            return 2

        result["test_cases"] = generate_test_cases(result, lang=args.lang)
        result["pytest_script"] = generate_playwright_script(result)
        result["summary"]["case_count"] = len(result["test_cases"])

        written = _write_artifacts(result, args)
        s = result.get("summary") or {}
        print(
            f"AutoQAScan | Target: {result.get('target_label')} | Gate: {result.get('gate_status')} | "
            f"Score: {result.get('health_score')} / {result.get('gate_threshold')} | "
            f"Defects: {s.get('defect_count', 0)} (S1={s.get('s1_count', 0)}, S2={s.get('s2_count', 0)}, "
            f"S3={s.get('s3_count', 0)}, S4={s.get('s4_count', 0)}) | Cases: {s.get('case_count', 0)}"
        )
        if written:
            print(f"Artifacts written: {', '.join(written)}")

        return _exit_code_for_gate(str(result.get("gate_status", "FAIL")), bool(args.fail_on_warn))
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
