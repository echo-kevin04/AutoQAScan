"""Test case, runnable Playwright/Pytest script, Excel/CSV, JUnit XML, JSON, and standalone HTML report generators."""

from __future__ import annotations

import copy
import csv
import html
import io
import json
import xml.etree.ElementTree as ET
from typing import Any, Dict, List
from urllib.parse import urlparse

import openpyxl
from openpyxl.styles import Font, PatternFill

DIMENSION_LABELS_EN: Dict[str, str] = {
    "stability": "Stability & Availability",
    "links_api": "Links & API Health",
    "forms_security": "Form Boundary & Probes",
    "http_security": "HTTP Security & Cookies",
    "performance": "Page Load Performance",
    "accessibility": "Accessibility & DOM",
    "manifest_config": "Manifest Security Flags",
    "permissions": "Sensitive Permissions",
    "components": "Exported Components",
    "secrets_network": "Secrets & Cleartext HTTP",
    "signature": "APK Signature Integrity",
    "size_hygiene": "Package Size Hygiene",
}

HEADERS_ZH = ["用例编号", "所属模块", "测试维度", "优先级", "用例标题", "前置条件", "操作步骤", "预期结果", "实际结果", "状态", "大白话说明"]
HEADERS_EN = ["Case ID", "Module", "Dimension", "Priority", "Title", "Precondition", "Steps", "Expected", "Actual", "Status", "Notes"]
CASE_KEYS = ["case_id", "module", "dimension", "priority", "title", "precondition", "steps", "expected", "actual", "status", "plain_note"]


def _norm_lang(lang: str = "en") -> str:
    return "zh" if str(lang or "en").strip().lower().startswith("zh") else "en"


def _dim_label(dim_key: str, scan_result: Dict[str, Any], lang: str) -> str:
    if lang == "en":
        return DIMENSION_LABELS_EN.get(dim_key, (scan_result.get("dimension_labels") or {}).get(dim_key, dim_key))
    return (scan_result.get("dimension_labels") or {}).get(dim_key, dim_key)


def generate_test_cases(scan_result: Dict[str, Any], lang: str = "en") -> List[Dict[str, str]]:
    """Build structured QA test cases (with executed PASS/FAIL status) from real scan evidence."""
    lcode = _norm_lang(lang)
    is_en = lcode == "en"
    cases: List[Dict[str, str]] = []
    seq = 1

    def add(module: str, dimension: str, priority: str, title: str, pre: str, steps: str, expected: str, actual: str, status: str, plain_note: str) -> None:
        nonlocal seq
        cases.append(
            {
                "case_id": f"TC-{seq:03d}",
                "module": module,
                "dimension": dimension,
                "priority": priority,
                "title": title,
                "precondition": pre,
                "steps": steps,
                "expected": expected,
                "actual": actual,
                "status": status,
                "plain_note": plain_note,
            }
        )
        seq += 1

    if scan_result.get("target_type") == "web":
        for p in scan_result.get("pages") or []:
            route = urlparse(p["url"]).path or "/"
            ok = p["status"] in range(200, 400) and p["js_errors"] == 0 and p["console_errors"] == 0
            if is_en:
                add(
                    module="Page Availability",
                    dimension=DIMENSION_LABELS_EN["stability"],
                    priority="P0",
                    title=f"Page loads cleanly without runtime errors: {route}",
                    pre="Target site is reachable",
                    steps=f"1. Open {p['url']} in browser\n2. Wait for load event\n3. Verify HTTP status and console logs",
                    expected="HTTP status < 400 with zero JS exceptions and zero console.error logs",
                    actual=f"HTTP {p['status']}, JS errors: {p['js_errors']}, Console errors: {p['console_errors']}, Load: {p['load_ms']} ms",
                    status="PASS" if ok else "FAIL",
                    plain_note="Ensures visitors do not encounter broken pages, blank screens, or uncaught frontend errors.",
                )
            else:
                add(
                    module="页面可用性",
                    dimension="稳定性与可用性",
                    priority="P0",
                    title=f"打开页面无报错且正常渲染: {route}",
                    pre="被测站点可访问",
                    steps=f"1. 使用浏览器打开 {p['url']}\n2. 等待页面 load 完成\n3. 观察状态码与 Console 报错",
                    expected="HTTP 状态码 < 400，无 JS 未捕获异常与 console.error",
                    actual=f"HTTP {p['status']}，JS报错 {p['js_errors']}，控制台报错 {p['console_errors']}，耗时 {p['load_ms']} ms",
                    status="PASS" if ok else "FAIL",
                    plain_note="保障用户打开页面不会遇到打不开、白屏或后台代码报错。",
                )
            if p["load_ms"] > 0:
                perf_ok = p["load_ms"] <= 3000
                if is_en:
                    add(
                        module="Page Performance",
                        dimension=DIMENSION_LABELS_EN["performance"],
                        priority="P1",
                        title=f"Initial page load time <= 3000ms: {route}",
                        pre="Standard network connection",
                        steps=f"1. Navigate to {p['url']}\n2. Measure Navigation Timing loadMs",
                        expected="loadMs <= 3000 ms",
                        actual=f"loadMs={p['load_ms']} ms (TTFB={p['ttfb_ms']} ms)",
                        status="PASS" if perf_ok else "FAIL",
                        plain_note="Pages slower than 3 seconds noticeably increase bounce rates.",
                    )
                else:
                    add(
                        module="页面性能",
                        dimension="页面加载性能",
                        priority="P1",
                        title=f"页面首屏加载耗时 <= 3000ms: {route}",
                        pre="常规网络环境",
                        steps=f"1. 访问 {p['url']}\n2. 记录 Navigation Timing loadMs",
                        expected="loadMs <= 3000ms",
                        actual=f"loadMs={p['load_ms']} ms (TTFB={p['ttfb_ms']} ms)",
                        status="PASS" if perf_ok else "FAIL",
                        plain_note="超过 3 秒用户容易觉得网站卡顿而直接离开。",
                    )

        seen_apis = set()
        for a in scan_result.get("apis") or []:
            key = f"{a['method']} {a['url']}"
            if key in seen_apis:
                continue
            seen_apis.add(key)
            ok = a["status"] < 400
            api_path = urlparse(a["url"]).path
            if is_en:
                add(
                    module="API Health",
                    dimension=DIMENSION_LABELS_EN["links_api"],
                    priority="P0" if not ok else "P1",
                    title=f"API returns healthy status: {a['method']} {api_path}",
                    pre="Request is triggered from page",
                    steps=f"1. Open {a['page']}\n2. Inspect {a['method']} {a['url']}",
                    expected="HTTP status < 400",
                    actual=f"HTTP {a['status']}, latency {a['elapsed_ms']} ms",
                    status="PASS" if ok else "FAIL",
                    plain_note="Confirms backend data endpoints respond without HTTP errors.",
                )
            else:
                add(
                    module="接口巡检",
                    dimension="链接与接口健康",
                    priority="P0" if not ok else "P1",
                    title=f"接口返回正常状态码: {a['method']} {api_path}",
                    pre="页面触发该接口请求",
                    steps=f"1. 访问页面 {a['page']}\n2. 拦截 {a['method']} {a['url']}",
                    expected="HTTP 状态码 < 400",
                    actual=f"HTTP {a['status']}，耗时 {a['elapsed_ms']} ms",
                    status="PASS" if ok else "FAIL",
                    plain_note="验证页面背后取数据的接口没有报错或超时。",
                )

        for dl in scan_result.get("dead_links") or []:
            if is_en:
                add(
                    module="Link Integrity",
                    dimension=DIMENSION_LABELS_EN["links_api"],
                    priority="P1",
                    title=f"Internal link resolves without error: {dl['url']}",
                    pre=f"Linked from {dl['source']}",
                    steps=f"1. Open {dl['source']}\n2. Request {dl['url']}",
                    expected="HTTP 2xx/3xx response",
                    actual=f"Returned HTTP {dl['status']}",
                    status="FAIL",
                    plain_note="Prevents users from hitting dead 404/error pages.",
                )
            else:
                add(
                    module="链接巡检",
                    dimension="链接与接口健康",
                    priority="P1",
                    title=f"点击站内链接无死链: {dl['url']}",
                    pre="位于来源页面 " + dl["source"],
                    steps=f"1. 访问 {dl['source']}\n2. 请求链接 {dl['url']}",
                    expected="返回 HTTP 2xx/3xx 有效页面",
                    actual=f"返回 HTTP {dl['status']}",
                    status="FAIL",
                    plain_note="防止用户点活动链接跳转到 404 报错页。",
                )

        for f in scan_result.get("forms") or []:
            action = f["action"] or "/"
            if is_en:
                add(
                    module="Form Boundary",
                    dimension=DIMENSION_LABELS_EN["forms_security"],
                    priority="P1",
                    title=f"Form input boundary & fallback ({f['method']} {action})",
                    pre=f"Located on {f['page']}",
                    steps="1. Submit empty, long (256 chars), and special-character inputs\n2. Verify validation message and status code",
                    expected="Graceful client/server validation without HTTP 500",
                    actual="Non-destructive GET probe recorded; verify mutating forms in staging",
                    status="MANUAL_TODO",
                    plain_note="Automated scanning skips mutating POST submissions to protect live data.",
                )
            else:
                add(
                    module="表单边界",
                    dimension="表单边界与安全探针",
                    priority="P1",
                    title=f"表单边界输入与异常兜底 ({f['method']} {action})",
                    pre="位于页面 " + f["page"],
                    steps="1. 分别提交空值、超长字符串(256字符)、特殊符号\n2. 观察前端提示与服务端状态码",
                    expected="返回友好校验提示，不触发 HTTP 500",
                    actual="非破坏性自动探针已记录；写操作表单请人工/测试环境验证",
                    status="MANUAL_TODO",
                    plain_note="自动扫描不随便提交新增/删除表单，避免污染线上数据。",
                )
    else:
        meta = scan_result.get("apk_meta") or {}
        if is_en:
            add(
                module="Manifest Config",
                dimension=DIMENSION_LABELS_EN["manifest_config"],
                priority="P0",
                title="Release APK disables android:debuggable",
                pre="Release APK package is available",
                steps="1. Parse AndroidManifest.xml\n2. Check android:debuggable",
                expected="debuggable=false",
                actual=f"debuggable={meta.get('debuggable')}",
                status="FAIL" if meta.get("debuggable") else "PASS",
                plain_note="Leaving debuggable=true allows attackers to attach debuggers and inspect app memory.",
            )
            add(
                module="Manifest Config",
                dimension=DIMENSION_LABELS_EN["manifest_config"],
                priority="P1",
                title="Disable android:allowBackup to protect local user data",
                pre="Release APK package is available",
                steps="1. Parse AndroidManifest.xml\n2. Check android:allowBackup",
                expected="allowBackup=false",
                actual=f"allowBackup={meta.get('allow_backup')}",
                status="FAIL" if meta.get("allow_backup") else "PASS",
                plain_note="Prevents local app storage from being backed up over USB debugging.",
            )
            add(
                module="Network Security",
                dimension=DIMENSION_LABELS_EN["manifest_config"],
                priority="P1",
                title="Disable cleartext HTTP traffic (usesCleartextTraffic=false)",
                pre="Release APK package is available",
                steps="1. Check usesCleartextTraffic attribute\n2. Inspect hardcoded DEX URLs",
                expected="usesCleartextTraffic=false and no cleartext API endpoints",
                actual=f"usesCleartextTraffic={meta.get('uses_cleartext')}",
                status="FAIL" if meta.get("uses_cleartext") else "PASS",
                plain_note="Cleartext HTTP traffic can be intercepted or tampered with on untrusted networks.",
            )
        else:
            add(
                module="打包配置",
                dimension="打包与安全开关",
                priority="P0",
                title="正式包关闭 debuggable 调试开关",
                pre="已获取待发布 APK",
                steps="1. 解析 AndroidManifest.xml\n2. 检查 android:debuggable",
                expected="debuggable=false",
                actual=f"debuggable={meta.get('debuggable')}",
                status="FAIL" if meta.get("debuggable") else "PASS",
                plain_note="正式包开着调试模式会被人挂载调试器窃取信息。",
            )
            add(
                module="打包配置",
                dimension="打包与安全开关",
                priority="P1",
                title="关闭 allowBackup 防止本地隐私数据导出",
                pre="已获取待发布 APK",
                steps="1. 解析 AndroidManifest.xml\n2. 检查 android:allowBackup",
                expected="allowBackup=false",
                actual=f"allowBackup={meta.get('allow_backup')}",
                status="FAIL" if meta.get("allow_backup") else "PASS",
                plain_note="防止手机连电脑后被一键备份导出本地缓存。",
            )
            add(
                module="网络安全",
                dimension="打包与安全开关",
                priority="P1",
                title="禁用明文 HTTP 通信 (usesCleartextTraffic=false)",
                pre="已获取待发布 APK",
                steps="1. 检查 usesCleartextTraffic 属性\n2. 核查 DEX 硬编码 URL",
                expected="usesCleartextTraffic=false 且无明文业务 API",
                actual=f"usesCleartextTraffic={meta.get('uses_cleartext')}",
                status="FAIL" if meta.get("uses_cleartext") else "PASS",
                plain_note="明文 HTTP 在公共 Wi-Fi 下容易被抓包偷看。",
            )
        for rp in scan_result.get("risky_permissions") or []:
            if is_en:
                add(
                    module="Permissions",
                    dimension=DIMENSION_LABELS_EN["permissions"],
                    priority="P1",
                    title=f"Graceful fallback when permission is denied: {rp['permission']}",
                    pre="Fresh install on test device",
                    steps=f"1. Trigger {rp['permission']}\n2. Deny or revoke permission\n3. Continue using feature",
                    expected="No crash or permission loop; clear guidance shown",
                    actual="Declared statically; verify dynamic behavior on device",
                    status="MANUAL_TODO",
                    plain_note="Apps must handle denied permissions without crashing.",
                )
            else:
                add(
                    module="权限合规",
                    dimension="敏感权限最小化",
                    priority="P1",
                    title=f"敏感权限拒绝/撤销兜底验证: {rp['label']}",
                    pre="测试机首次安装启动 App",
                    steps=f"1. 触发申请 {rp['permission']}\n2. 点击「拒绝」或「仅使用期间允许」\n3. 继续操作相关功能",
                    expected="不闪退、不死循环弹窗，并给出清晰引导文案",
                    actual="静态已检出声明，需在真机完成动态回归",
                    status="MANUAL_TODO",
                    plain_note="很多用户会拒绝给权限，App 拒绝后绝不能直接闪退。",
                )
        for ec in scan_result.get("exposed_components") or []:
            if is_en:
                add(
                    module="Component Security",
                    dimension=DIMENSION_LABELS_EN["components"],
                    priority="P1",
                    title=f"Unprotected exported component check: {ec['name']}",
                    pre="Prepared adb debug environment",
                    steps=f"1. Confirm whether {ec['kind']} {ec['name']} must be exported\n2. Attempt unprivileged launch from another app",
                    expected="Internal components cannot be launched externally",
                    actual=f"exported={ec['exported']}, permission=None",
                    status="FAIL",
                    plain_note="Prevents malicious apps from bypassing login to invoke internal screens/services.",
                )
            else:
                add(
                    module="组件安全",
                    dimension="组件暴露防越权",
                    priority="P1",
                    title=f"未保护暴露组件越权调用检查: {ec['name']}",
                    pre="准备 adb 调试环境",
                    steps=f"1. 检查 {ec['kind']} {ec['name']} 是否必须对外暴露\n2. 尝试从第三方应用无权限拉起",
                    expected="非公开组件不可被第三方 App 唤起",
                    actual=f"exported={ec['exported']}, permission=None",
                    status="FAIL",
                    plain_note="防止其他恶意 App 绕过登录直接打开内部页面。",
                )

    if not cases:
        if is_en:
            add("Baseline", "General", "P1", "Baseline availability check", "Target ready", "Run baseline scan", "No blocking failures", "Passed baseline scan", "PASS", "Baseline inspection summary.")
        else:
            add("基线检查", "通用", "P1", "基础可用性回归", "被测对象就绪", "执行基线启动检查", "无阻断性异常", "已通过基础扫描", "PASS", "基础巡检结果汇总。")
    return cases


def generate_playwright_script(scan_result: Dict[str, Any]) -> str:
    """Generate an immediately runnable pytest + playwright Python regression test file."""
    if scan_result.get("target_type") != "web":
        pkg = (scan_result.get("apk_meta") or {}).get("package") or "app.apk"
        return (
            f'"""AutoQAScan APK static verification template for {pkg}."""\n\n'
            "from pathlib import Path\n"
            "from core.apk_analyzer import analyze_apk_bytes\n\n\n"
            "def test_apk_release_quality_gate():\n"
            f'    apk_path = Path("path/to/{pkg}.apk")\n'
            '    assert apk_path.exists(), "Replace apk_path with your real APK file path"\n'
            "    report = analyze_apk_bytes(apk_path.read_bytes(), apk_path.name)\n"
            '    assert report["summary"]["s1_count"] == 0, f"S1 security blockers found: {report[\'defects\']}"\n'
            '    assert report["apk_meta"]["debuggable"] is False\n'
            '    assert report["apk_meta"]["allow_backup"] is False\n'
        )

    pages = scan_result.get("pages") or []
    routes_repr = repr([{"url": p["url"], "expected_title": p["title"]} for p in pages])
    base_url = scan_result.get("target_label", "")
    lines = [
        f'"""AutoQAScan generated Playwright + Pytest regression script for {base_url}."""',
        "",
        "import pytest",
        "from playwright.sync_api import sync_playwright",
        "",
        f"TARGET_ROUTES = {routes_repr}",
        "",
        "",
        '@pytest.fixture(scope="module")',
        "def browser():",
        "    with sync_playwright() as pw:",
        "        for opts in [{'headless': True}, {'channel': 'chrome', 'headless': True}, {'channel': 'msedge', 'headless': True}]:",
        "            try:",
        "                b = pw.chromium.launch(**opts)",
        "                yield b",
        "                b.close()",
        "                return",
        "            except Exception:",
        "                continue",
        "        raise RuntimeError('No Chromium/Chrome/Edge browser available')",
        "",
        "",
        '@pytest.mark.parametrize("route", TARGET_ROUTES)',
        "def test_route_availability_and_zero_runtime_errors(browser, route):",
        "    page = browser.new_page()",
        "    page_errors = []",
        "    console_errors = []",
        '    page.on("pageerror", lambda err: page_errors.append(str(err)))',
        '    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)',
        "    try:",
        '        resp = page.goto(route["url"], wait_until="load", timeout=15000)',
        "        assert resp is not None and resp.status < 400, f\"HTTP error on {route['url']}: {resp.status if resp else None}\"",
        '        assert len(page_errors) == 0, f"Uncaught JS errors: {page_errors}"',
        '        assert len(console_errors) == 0, f"Console errors: {console_errors}"',
        '        if route["expected_title"]:',
        '            assert page.title() == route["expected_title"]',
        "    finally:",
        "        page.close()",
        "",
    ]
    return "\n".join(lines)


def export_cases_csv(cases: List[Dict[str, str]], lang: str = "en") -> bytes:
    headers = HEADERS_ZH if _norm_lang(lang) == "zh" else HEADERS_EN
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(headers)
    for c in cases:
        w.writerow([c.get(k, "") for k in CASE_KEYS])
    return buf.getvalue().encode("utf-8-sig")


def export_cases_xlsx(cases: List[Dict[str, str]], lang: str = "en") -> bytes:
    headers = HEADERS_ZH if _norm_lang(lang) == "zh" else HEADERS_EN
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "AutoQAScanCases"

    fill = PatternFill(start_color="DBEAFE", end_color="DBEAFE", fill_type="solid")
    font = Font(bold=True, color="1E3A8A")
    for idx, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=idx, value=h)
        cell.fill = fill
        cell.font = font

    for r_idx, c in enumerate(cases, 2):
        for c_idx, k in enumerate(CASE_KEYS, 1):
            ws.cell(row=r_idx, column=c_idx, value=c.get(k, ""))

    widths = [10, 18, 22, 8, 38, 22, 38, 28, 30, 13, 36]
    for idx, w in enumerate(widths, 1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(idx)].width = w

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def export_html_report(scan_result: Dict[str, Any], lang: str = "en") -> bytes:
    lcode = _norm_lang(lang)
    is_en = lcode == "en"
    e = html.escape
    cases = generate_test_cases(scan_result, lang=lcode) if is_en else (scan_result.get("test_cases") or generate_test_cases(scan_result, lang=lcode))
    dim_scores = scan_result.get("dimension_scores") or {}

    dim_rows = "".join(
        f'<div class="dim-item"><span>{e(_dim_label(k, scan_result, lcode))}</span>'
        f'<div class="bar"><div style="width:{v}%"></div></div><strong>{v}</strong></div>'
        for k, v in dim_scores.items()
    )

    if is_en:
        defect_cards = "".join(
            f'<div class="defect sev-{e(d["severity"])}">'
            f'<div class="d-head"><strong>[{e(d["id"])} · {e(d["severity"])}] {e(d["title"])}</strong>'
            f'<span>{e(_dim_label(d["dimension"], scan_result, lcode))}</span></div>'
            f'<p><b>Impact:</b> {e(d["plain_explain"])}</p>'
            f'<p><b>Fix Advice:</b> {e(d["fix_advice"])}</p>'
            f'<p class="muted"><b>Location:</b> {e(d["location"])} | <b>Evidence:</b> {e(d["evidence"])}</p>'
            f'</div>'
            for d in (scan_result.get("defects") or [])
        ) or "<p>No defects detected in this automated scan.</p>"
    else:
        defect_cards = "".join(
            f'<div class="defect sev-{e(d["severity"])}">'
            f'<div class="d-head"><strong>[{e(d["id"])} · {e(d["severity"])}] {e(d["title"])}</strong>'
            f'<span>{e(_dim_label(d["dimension"], scan_result, lcode))}</span></div>'
            f'<p><b>大白话说明：</b>{e(d["plain_explain"])}</p>'
            f'<p><b>开发修复建议：</b>{e(d["fix_advice"])}</p>'
            f'<p class="muted"><b>位置：</b>{e(d["location"])} | <b>证据：</b>{e(d["evidence"])}</p>'
            f'</div>'
            for d in (scan_result.get("defects") or [])
        ) or "<p>本次自动化检测未发现缺陷。</p>"

    shots = ""
    for p in (scan_result.get("pages") or []):
        if p.get("screenshot_b64"):
            shots += (
                f'<div class="shot"><img src="data:image/png;base64,{p["screenshot_b64"]}" />'
                f'<div>{e(p["url"])} (HTTP {p["status"]}, {p["load_ms"]} ms)</div></div>'
            )

    case_rows = "".join(
        f'<tr><td>{e(c["case_id"])}</td><td>{e(c["priority"])}</td><td>{e(c["title"])}</td>'
        f'<td>{e(c["actual"])}</td><td class="st-{e(c["status"])}">{e(c["status"])}</td></tr>'
        for c in cases
    )

    gate = scan_result.get("gate_status", "FAIL")
    t = (
        {
            "html_lang": "en",
            "page_title": "AutoQAScan QA Report",
            "h1": "AutoQAScan Automated Quality Gate Report",
            "target_line": f"Target: {e(scan_result.get('target_label', ''))} · Type: {e(str(scan_result.get('target_type', '')).upper())} · Time: {e(str(scan_result.get('created_at', '')))}",
            "cov_label": "Coverage Note",
            "score_unit": "pts",
            "threshold_label": f"Gate Threshold: {scan_result.get('gate_threshold')} pts",
            "h_dims": "6-Dimension Quality Scores",
            "h_shots": "Captured Page Screenshots",
            "h_defects": "Detected Defects (Impact, Fix Advice & Evidence)",
            "h_cases": f"Structured Test Cases & Executed Results ({len(cases)} cases)",
            "th": ("ID", "Priority", "Title", "Actual", "Status"),
        }
        if is_en
        else {
            "html_lang": "zh-CN",
            "page_title": "AutoQAScan 测试报告",
            "h1": "AutoQAScan 自动化质量门禁报告",
            "target_line": f"对象：{e(scan_result.get('target_label', ''))} · 类型：{e(str(scan_result.get('target_type', '')).upper())} · 时间：{e(str(scan_result.get('created_at', '')))}",
            "cov_label": "覆盖边界说明",
            "score_unit": "分",
            "threshold_label": f"门禁阈值：{scan_result.get('gate_threshold')} 分",
            "h_dims": "六维度评分",
            "h_shots": "页面实拍截图证据",
            "h_defects": "检出缺陷清单（大白话说明 + 修复建议 + 技术证据）",
            "h_cases": f"结构化测试用例与执行结果 ({len(cases)} 条)",
            "th": ("编号", "优先级", "标题", "实际结果", "状态"),
        }
    )

    cov_text = (
        "Automated black-box inspection covers technical baselines only. Domain business rules, multi-role approval matrices, and payment reconciliation require PRD-backed test cases."
        if is_en
        else scan_result.get("coverage_note", "")
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="{t['html_lang']}">
<head>
<meta charset="UTF-8" />
<title>{t['page_title']} · {e(scan_result.get("target_label", ""))}</title>
<style>
  body {{ font-family: -apple-system, "Segoe UI", "PingFang SC", sans-serif; margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  .hero {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }}
  .badge {{ padding: 8px 18px; border-radius: 999px; font-weight: 800; font-size: 16px; }}
  .badge.PASS {{ background: #dcfce7; color: #166534; }}
  .badge.WARN {{ background: #fef3c7; color: #92400e; }}
  .badge.FAIL {{ background: #fee2e2; color: #991b1b; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 18px; margin-bottom: 16px; }}
  .dim-item {{ display: grid; grid-template-columns: 180px 1fr 44px; align-items: center; gap: 10px; margin: 8px 0; }}
  .bar {{ height: 10px; background: #e2e8f0; border-radius: 99px; overflow: hidden; }}
  .bar div {{ height: 100%; background: #2563eb; }}
  .defect {{ border: 1px solid #e2e8f0; border-left: 4px solid #64748b; border-radius: 8px; padding: 12px; margin-bottom: 10px; }}
  .defect.sev-S1 {{ border-left-color: #dc2626; background: #fef2f2; }}
  .defect.sev-S2 {{ border-left-color: #ea580c; background: #fff7ed; }}
  .defect.sev-S3 {{ border-left-color: #d97706; background: #fffbeb; }}
  .d-head {{ display: flex; justify-content: space-between; gap: 10px; margin-bottom: 6px; }}
  .muted {{ color: #64748b; font-size: 12px; }}
  .shots {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 12px; }}
  .shot img {{ width: 100%; border: 1px solid #cbd5e1; border-radius: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 7px 9px; text-align: left; }}
  th {{ background: #f1f5f9; }}
  .st-PASS {{ color: #166534; font-weight: 700; }}
  .st-FAIL {{ color: #dc2626; font-weight: 700; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1 style="margin:0 0 6px;">{t['h1']}</h1>
      <div class="muted">{t['target_line']}</div>
      <div class="muted" style="margin-top:4px;">{t['cov_label']}: {e(cov_text)}</div>
    </div>
    <div style="text-align:right;">
      <div class="badge {e(gate)}">{e(gate)} · {scan_result.get("health_score")} {t['score_unit']}</div>
      <div class="muted" style="margin-top:6px;">{t['threshold_label']}</div>
    </div>
  </div>
  <div class="card"><h2>{t['h_dims']}</h2>{dim_rows}</div>
  {"<div class='card'><h2>" + t['h_shots'] + "</h2><div class='shots'>" + shots + "</div></div>" if shots else ""}
  <div class="card"><h2>{t['h_defects']}</h2>{defect_cards}</div>
  <div class="card"><h2>{t['h_cases']}</h2>
    <table><thead><tr><th>{t['th'][0]}</th><th>{t['th'][1]}</th><th>{t['th'][2]}</th><th>{t['th'][3]}</th><th>{t['th'][4]}</th></tr></thead><tbody>{case_rows}</tbody></table>
  </div>
</div>
</body>
</html>"""
    return html_doc.encode("utf-8")


def export_junit_xml(scan_result: Dict[str, Any], lang: str = "en") -> bytes:
    """Export scan test cases and high-severity defects as standard JUnit XML for CI pipelines."""
    lcode = _norm_lang(lang)
    cases = generate_test_cases(scan_result, lang=lcode)
    total_sec = round(float(scan_result.get("duration_ms") or 0.0) / 1000.0, 3)
    target = str(scan_result.get("target_label") or scan_result.get("run_id") or "target")

    suites = ET.Element("testsuites")
    suite = ET.SubElement(
        suites,
        "testsuite",
        attrib={
            "name": "AutoQAScan",
            "tests": "0",
            "failures": "0",
            "skipped": "0",
            "time": f"{total_sec:.3f}",
        },
    )

    tests_count = 0
    failures_count = 0
    skipped_count = 0

    for c in cases:
        tests_count += 1
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": f"autoqascan.{c.get('module', 'general')}",
                "name": f"{c.get('case_id', 'TC')} {c.get('title', '')}",
            },
        )
        st = c.get("status", "PASS")
        if st == "FAIL":
            failures_count += 1
            fail_el = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "message": str(c.get("actual") or "QA check failed"),
                    "type": "QA_DEFECT",
                },
            )
            fail_el.text = f"Expected: {c.get('expected', '')}\nActual: {c.get('actual', '')}\nNote: {c.get('plain_note', '')}"
        elif st == "MANUAL_TODO":
            skipped_count += 1
            ET.SubElement(
                tc,
                "skipped",
                attrib={"message": "Manual verification required"},
            )

    # Guarantee CI reports failure on FAIL gate even if an S1/S2 defect has no dedicated failed test case
    high_defects = [d for d in (scan_result.get("defects") or []) if d.get("severity") in ("S1", "S2")]
    if failures_count == 0 and scan_result.get("gate_status") == "FAIL":
        if high_defects:
            for d in high_defects:
                tests_count += 1
                failures_count += 1
                tc = ET.SubElement(
                    suite,
                    "testcase",
                    attrib={
                        "classname": f"autoqascan.defect.{d.get('dimension', 'general')}",
                        "name": f"{d.get('id', 'BUG')} [{d.get('severity', 'S1')}] {d.get('title', '')}",
                    },
                )
                fail_el = ET.SubElement(
                    tc,
                    "failure",
                    attrib={
                        "message": f"{d.get('location', target)}: {d.get('title', '')}",
                        "type": f"QA_{d.get('severity', 'S1')}",
                    },
                )
                fail_el.text = f"Evidence: {d.get('evidence', '')}\nFix: {d.get('fix_advice', '')}"
        else:
            tests_count += 1
            failures_count += 1
            tc = ET.SubElement(suite, "testcase", attrib={"classname": "autoqascan.gate", "name": f"Quality gate on {target}"})
            ET.SubElement(tc, "failure", attrib={"message": f"Gate FAIL ({scan_result.get('health_score')} < {scan_result.get('gate_threshold')})", "type": "QA_GATE"})

    suite.set("tests", str(tests_count))
    suite.set("failures", str(failures_count))
    suite.set("skipped", str(skipped_count))
    suites.set("tests", str(tests_count))
    suites.set("failures", str(failures_count))
    suites.set("skipped", str(skipped_count))

    xml_bytes = ET.tostring(suites, encoding="utf-8", xml_declaration=True)
    return xml_bytes


def export_json_report(scan_result: Dict[str, Any], include_screenshots: bool = False) -> bytes:
    """Export scan report as formatted UTF-8 JSON (omits base64 screenshots by default)."""
    payload = copy.deepcopy(scan_result)
    if not include_screenshots:
        for p in payload.get("pages") or []:
            if isinstance(p, dict) and p.get("screenshot_b64"):
                p["screenshot_b64"] = "[omitted]"
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")
