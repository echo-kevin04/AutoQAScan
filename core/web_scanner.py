"""Real headless Playwright multi-page automated Web QA scanner."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import math
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import requests
from playwright.sync_api import sync_playwright

DIMENSION_LABELS = {
    "stability": "稳定性与可用性",
    "links_api": "链接与接口健康",
    "forms_security": "表单边界与安全探针",
    "http_security": "HTTP 安全头与 Cookie",
    "performance": "页面加载性能",
    "accessibility": "无障碍与交互规范",
}

SEVERITY_DEDUCTIONS = {
    "S1": 22,
    "S2": 12,
    "S3": 5,
    "S4": 2,
}


def _fp(dimension: str, code: str, location: str) -> str:
    raw = f"{dimension}|{code}|{location}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:12]


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(len(ordered) * pct / 100.0) - 1))
    return round(ordered[idx], 1)


def _launch_browser(pw):
    """Try bundled Chromium, then system Chrome, then system Edge."""
    attempts = [
        ("bundled_chromium", {"headless": True}),
        ("system_chrome", {"channel": "chrome", "headless": True}),
        ("system_edge", {"channel": "msedge", "headless": True}),
    ]
    last_err = None
    for name, kwargs in attempts:
        try:
            browser = pw.chromium.launch(**kwargs)
            return browser, name
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"无法启动任何无头浏览器 (Chromium/Chrome/Edge): {last_err}")


def _validate_target_url(url: str) -> str:
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("请输入以 http:// 或 https:// 开头的有效网站地址。")
    return cleaned


def _is_excluded(url: str, patterns: List[str]) -> bool:
    """Match URL against case-insensitive substring or glob pattern."""
    low_url = (url or "").lower()
    for pat in patterns:
        p = pat.lower()
        if p in low_url or fnmatch.fnmatch(low_url, p):
            return True
    return False


def _sanitize_headers(extra_headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    if not extra_headers:
        return {}
    clean: Dict[str, str] = {}
    for k, v in extra_headers.items():
        ks = str(k).strip()
        vs = str(v).strip()
        if ks and vs:
            clean[ks] = vs
    return clean


def _sanitize_excludes(exclude_patterns: Optional[List[str]]) -> List[str]:
    if not exclude_patterns:
        return []
    return [str(p).strip() for p in exclude_patterns if str(p).strip()]


def scan_website(
    url: str,
    max_pages: int = 5,
    timeout_ms: int = 15000,
    run_form_probes: bool = True,
    gate_threshold: float = 90.0,
    extra_headers: Optional[Dict[str, str]] = None,
    exclude_patterns: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Crawl up to max_pages same-origin routes with real headless browser checks."""
    start_url = _validate_target_url(url)
    parsed_start = urlparse(start_url)
    origin = f"{parsed_start.scheme}://{parsed_start.netloc}"
    max_pages = max(1, min(int(max_pages), 12))
    clean_headers = _sanitize_headers(extra_headers)
    clean_excludes = _sanitize_excludes(exclude_patterns)
    skipped_excluded_links = 0
    t_start = time.perf_counter()

    defects: List[Dict[str, Any]] = []
    seen_fps: Set[str] = set()
    defect_seq = 1

    def add_defect(
        dimension: str,
        code: str,
        severity: str,
        priority: str,
        title: str,
        plain_explain: str,
        fix_advice: str,
        location: str,
        evidence: str,
    ) -> None:
        nonlocal defect_seq
        fp = _fp(dimension, code, location)
        if fp in seen_fps:
            return
        seen_fps.add(fp)
        defects.append(
            {
                "id": f"BUG-{defect_seq:03d}",
                "fingerprint": fp,
                "dimension": dimension,
                "code": code,
                "severity": severity,
                "priority": priority,
                "title": title,
                "plain_explain": plain_explain,
                "fix_advice": fix_advice,
                "location": location,
                "evidence": evidence[:500],
            }
        )
        defect_seq += 1

    pages_report: List[Dict[str, Any]] = []
    api_calls: List[Dict[str, Any]] = []
    checked_links: Set[str] = set()
    dead_links: List[Dict[str, Any]] = []
    discovered_forms: List[Dict[str, Any]] = []
    probe_logs: List[Dict[str, Any]] = []
    visited: Set[str] = set()
    queue: deque[str] = deque([start_url])
    browser_engine = "unknown"

    with sync_playwright() as pw:
        browser, browser_engine = _launch_browser(pw)
        ctx_kwargs: Dict[str, Any] = {"viewport": {"width": 1280, "height": 760}}
        if clean_headers:
            ctx_kwargs["extra_http_headers"] = clean_headers
        context = browser.new_context(**ctx_kwargs)
        try:
            while queue and len(visited) < max_pages:
                cur_url = queue.popleft().split("#")[0]
                if cur_url in visited:
                    continue
                visited.add(cur_url)

                page = context.new_page()
                page_console_errors: List[str] = []
                page_js_errors: List[str] = []
                page_failed_reqs: List[str] = []
                req_start_times: Dict[int, float] = {}
                main_headers: Dict[str, str] = {}
                main_status = 0

                def on_console(msg) -> None:
                    if msg.type == "error":
                        page_console_errors.append(msg.text)

                def on_pageerror(err) -> None:
                    page_js_errors.append(str(err))

                def on_request(req) -> None:
                    req_start_times[id(req)] = time.perf_counter()

                def on_request_failed(req) -> None:
                    page_failed_reqs.append(f"{req.method} {req.url} ({req.failure})")

                def on_response(resp) -> None:
                    nonlocal main_headers, main_status
                    req = resp.request
                    st_time = req_start_times.pop(id(req), None)
                    elapsed = round((time.perf_counter() - st_time) * 1000, 1) if st_time else 0.0
                    ctype = (resp.headers.get("content-type") or "").lower()
                    if resp.url.rstrip("/") == cur_url.rstrip("/") and req.resource_type == "document":
                        main_status = resp.status
                        main_headers = {k.lower(): v for k, v in resp.headers.items()}
                    if req.resource_type in ("xhr", "fetch") or "application/json" in ctype:
                        api_calls.append(
                            {
                                "page": cur_url,
                                "method": req.method,
                                "url": resp.url,
                                "status": resp.status,
                                "elapsed_ms": elapsed,
                                "content_type": ctype.split(";")[0],
                            }
                        )
                    if resp.status >= 400:
                        page_failed_reqs.append(f"HTTP {resp.status} {req.method} {resp.url}")

                page.on("console", on_console)
                page.on("pageerror", on_pageerror)
                page.on("request", on_request)
                page.on("requestfailed", on_request_failed)
                page.on("response", on_response)

                nav_t0 = time.perf_counter()
                try:
                    resp = page.goto(cur_url, wait_until="load", timeout=timeout_ms)
                    if resp is not None and main_status == 0:
                        main_status = resp.status
                        main_headers = {k.lower(): v for k, v in resp.headers.items()}
                    page.wait_for_timeout(450)
                except Exception as exc:
                    add_defect(
                        "stability",
                        "PAGE_LOAD_FAILED",
                        "S1",
                        "P0",
                        f"页面无法打开：{cur_url}",
                        "用户访问这个网址时会出现超时或无法加载，直接影响正常使用。",
                        "检查服务是否启动、URL 是否正确、网络连通性及服务端响应超时设置。",
                        cur_url,
                        str(exc),
                    )
                    pages_report.append(
                        {
                            "url": cur_url,
                            "status": 0,
                            "title": "(加载失败)",
                            "load_ms": round((time.perf_counter() - nav_t0) * 1000, 1),
                            "ttfb_ms": 0.0,
                            "dom_ready_ms": 0.0,
                            "console_errors": len(page_console_errors),
                            "js_errors": len(page_js_errors),
                            "failed_reqs": len(page_failed_reqs) + 1,
                            "links_count": 0,
                            "forms_count": 0,
                            "screenshot_b64": "",
                        }
                    )
                    page.close()
                    continue

                if main_status >= 400:
                    sev = "S1" if main_status >= 500 else "S2"
                    add_defect(
                        "stability",
                        f"HTTP_{main_status}",
                        sev,
                        "P0" if sev == "S1" else "P1",
                        f"页面返回异常状态码 HTTP {main_status}",
                        "用户打开该页面看到的是报错页或页面不存在，属于可用性缺陷。",
                        "排查路由配置、后端接口异常日志，若为下线页面需移除入口链接。",
                        cur_url,
                        f"HTTP status {main_status}",
                    )

                # DOM & Performance Inspection
                dom_info = page.evaluate(
                    """() => {
                      const nav = performance.getEntriesByType('navigation')[0];
                      const resources = performance.getEntriesByType('resource') || [];
                      const bigAssets = resources
                        .filter(r => (r.transferSize || 0) > 1024 * 1024)
                        .map(r => ({ name: r.name, kb: Math.round((r.transferSize || 0) / 1024) }));

                      const links = Array.from(document.querySelectorAll('a[href]'))
                        .map(a => a.getAttribute('href'))
                        .filter(h => h && !h.startsWith('javascript:') && !h.startsWith('mailto:') && !h.startsWith('#'));

                      const imgsMissingAlt = Array.from(document.querySelectorAll('img'))
                        .filter(img => !img.hasAttribute('alt') || img.getAttribute('alt').trim() === '')
                        .length;

                      const unlabeledInputs = Array.from(document.querySelectorAll('input, select, textarea'))
                        .filter(el => {
                          const t = (el.getAttribute('type') || '').toLowerCase();
                          if (['hidden', 'submit', 'button'].includes(t)) return false;
                          const id = el.getAttribute('id');
                          const hasForLabel = id && document.querySelector(`label[for="${CSS.escape(id)}"]`);
                          const hasWrapLabel = el.closest('label');
                          const hasAria = el.getAttribute('aria-label') || el.getAttribute('aria-labelledby');
                          return !hasForLabel && !hasWrapLabel && !hasAria;
                        }).length;

                      const emptyButtons = Array.from(document.querySelectorAll('button'))
                        .filter(b => !(b.innerText || '').trim() && !b.getAttribute('aria-label') && !b.getAttribute('title'))
                        .length;

                      const ids = {};
                      let dupIds = [];
                      document.querySelectorAll('[id]').forEach(el => {
                        const id = el.id;
                        if (!id) return;
                        ids[id] = (ids[id] || 0) + 1;
                        if (ids[id] === 2) dupIds.push(id);
                      });

                      const forms = Array.from(document.querySelectorAll('form')).map((f, idx) => ({
                        index: idx,
                        method: (f.getAttribute('method') || 'GET').toUpperCase(),
                        action: f.getAttribute('action') || '',
                        inputs: Array.from(f.querySelectorAll('input, textarea')).map(inp => ({
                          name: inp.getAttribute('name') || '',
                          type: (inp.getAttribute('type') || 'text').toLowerCase(),
                          required: inp.hasAttribute('required')
                        }))
                      }));

                      const mixedContent = window.location.protocol === 'https:'
                        ? Array.from(document.querySelectorAll('img[src^="http://"], script[src^="http://"], link[href^="http://"]')).length
                        : 0;

                      const textLen = (document.body && document.body.innerText ? document.body.innerText.trim().length : 0);
                      const hasMedia = document.querySelectorAll('img, canvas, svg, video').length > 0;

                      return {
                        title: document.title || '',
                        textLen,
                        hasMedia,
                        ttfbMs: nav ? Math.round(nav.responseStart - nav.startTime) : 0,
                        domReadyMs: nav ? Math.round(nav.domContentLoadedEventEnd - nav.startTime) : 0,
                        loadMs: nav ? Math.round(nav.loadEventEnd - nav.startTime) : 0,
                        resourceCount: resources.length,
                        bigAssets,
                        links,
                        imgsMissingAlt,
                        unlabeledInputs,
                        emptyButtons,
                        dupIds,
                        forms,
                        mixedContent
                      };
                    }"""
                )

                # Capture real screenshot for first page or any page with errors
                screenshot_b64 = ""
                if len(pages_report) == 0 or page_js_errors or page_console_errors or main_status >= 400 or page_failed_reqs:
                    try:
                        shot = page.screenshot(type="png", full_page=False)
                        screenshot_b64 = base64.b64encode(shot).decode("ascii")
                    except Exception:
                        screenshot_b64 = ""

                # 1. Stability checks
                if dom_info["textLen"] < 10 and not dom_info["hasMedia"] and main_status == 200:
                    add_defect(
                        "stability",
                        "BLANK_PAGE",
                        "S1",
                        "P0",
                        "页面疑似白屏（无可见文字与内容）",
                        "网页虽然返回了成功状态，但用户打开后可能看到一片空白，什么都点不了。",
                        "检查前端脚本是否崩溃、根容器挂载逻辑与异步接口失败兜底。",
                        cur_url,
                        f"textLen={dom_info['textLen']}, hasMedia={dom_info['hasMedia']}",
                    )

                for err_txt in page_js_errors:
                    add_defect(
                        "stability",
                        "UNCAUGHT_JS_ERROR",
                        "S1",
                        "P0",
                        "页面发生未捕获的 JavaScript 运行时报错",
                        "浏览器后台代码直接报错崩溃，可能导致按钮点击无反应或页面卡死。",
                        "根据报错堆栈定位前端脚本空指针或语法错误，增加异常捕获兜底。",
                        cur_url,
                        err_txt,
                    )

                for c_err in page_console_errors:
                    add_defect(
                        "stability",
                        "CONSOLE_ERROR",
                        "S2",
                        "P1",
                        "浏览器控制台输出错误日志 (console.error)",
                        "虽然页面可能还能看到内容，但内部某项功能或接口调用已经失败。",
                        "排查开发者工具 Console 中的报错来源，修复异常接口或资源加载错误。",
                        cur_url,
                        c_err,
                    )

                # 2. HTTP Security headers & Cookie checks (check on entry page and any distinct header profile)
                if cur_url == start_url:
                    sec_checks = [
                        ("content-security-policy", "MISSING_CSP", "S3", "缺少 Content-Security-Policy (CSP) 安全响应头", "缺少内容安全策略时，若网站存在脚本注入漏洞，攻击者更容易执行恶意代码。", "在 Nginx / 后端响应中添加合理的 Content-Security-Policy 头。"),
                        ("x-frame-options", "MISSING_XFO", "S3", "缺少 X-Frame-Options 防点击劫持头", "恶意网站可能把这个页面偷偷嵌进透明框里，诱导用户误点按钮。", "设置响应头 X-Frame-Options: SAMEORIGIN 或 DENY。"),
                        ("x-content-type-options", "MISSING_XCTO", "S3", "缺少 X-Content-Type-Options: nosniff", "浏览器可能错误猜测文件类型，带来静态资源解析安全风险。", "设置响应头 X-Content-Type-Options: nosniff。"),
                        ("referrer-policy", "MISSING_REFERRER", "S4", "缺少 Referrer-Policy 隐私策略头", "跳转到外部网站时可能把当前页面的完整地址参数泄露给对方。", "建议设置 Referrer-Policy: strict-origin-when-cross-origin。"),
                    ]
                    if parsed_start.scheme == "https":
                        sec_checks.append(
                            ("strict-transport-security", "MISSING_HSTS", "S3", "HTTPS 站点缺少 HSTS 强制加密头", "首次访问时仍有被降级到明文 HTTP 劫持的理论风险。", "在 HTTPS 网关添加 Strict-Transport-Security: max-age=31536000。"),
                        )
                    for hdr, code, sev, title, plain, fix in sec_checks:
                        if hdr not in main_headers:
                            add_defect("http_security", code, sev, "P2", title, plain, fix, cur_url, f"Response header '{hdr}' is absent")

                    if dom_info["mixedContent"] > 0:
                        add_defect(
                            "http_security",
                            "MIXED_CONTENT",
                            "S2",
                            "P1",
                            "HTTPS 页面引用了明文 HTTP 资源",
                            "安全页面混入不加密资源会被浏览器拦截或显示不安全警告。",
                            "将所有静态资源与接口链接统一改为 HTTPS。",
                            cur_url,
                            f"{dom_info['mixedContent']} insecure http:// elements",
                        )

                    for ck in context.cookies():
                        if ck.get("httpOnly") is False:
                            add_defect(
                                "http_security",
                                "COOKIE_NO_HTTPONLY",
                                "S3",
                                "P2",
                                f"Cookie '{ck.get('name')}' 未启用 HttpOnly 保护",
                                "脚本可以直接读取该 Cookie，若发生 XSS 漏洞更容易被盗取会话。",
                                "对登录态与敏感 Cookie 设置 HttpOnly 与 SameSite=Lax/Strict。",
                                cur_url,
                                f"cookie={ck.get('name')}, httpOnly=False, secure={ck.get('secure')}",
                            )

                # 3. Performance checks
                load_ms = dom_info["loadMs"] if dom_info["loadMs"] > 0 else round((time.perf_counter() - nav_t0) * 1000, 1)
                if load_ms > 3000:
                    add_defect(
                        "performance",
                        "SLOW_PAGE_LOAD",
                        "S2",
                        "P1",
                        f"页面完全加载耗时偏慢 ({load_ms} ms)",
                        "用户打开页面需要等待超过 3 秒，容易觉得网站卡顿甚至直接关闭。",
                        "检查大图压缩、开启 Gzip/Brotli、延迟加载非首屏脚本与接口缓存。",
                        cur_url,
                        f"load_ms={load_ms}, ttfb_ms={dom_info['ttfbMs']}",
                    )
                for big in dom_info["bigAssets"][:3]:
                    add_defect(
                        "performance",
                        "LARGE_ASSET",
                        "S3",
                        "P2",
                        f"静态资源体积过大 ({big['kb']} KB)",
                        "单个图片或脚本文件超过 1MB，手机流量或弱网下打开会非常慢。",
                        "对图片转 WebP 压缩，对 JS/CSS 做代码拆分与按需加载。",
                        big["name"],
                        f"transferSize={big['kb']} KB",
                    )

                # 4. Accessibility checks
                if not dom_info["title"].strip():
                    add_defect("accessibility", "MISSING_TITLE", "S4", "P2", "页面缺少 <title> 标题", "浏览器标签页显示空白或网址，不利于用户识别和搜索引擎收录。", "在 HTML <head> 中补充清晰的 <title>。", cur_url, "empty document.title")
                if dom_info["imgsMissingAlt"] > 0:
                    add_defect("accessibility", "IMG_MISSING_ALT", "S4", "P2", f"发现 {dom_info['imgsMissingAlt']} 张图片缺少 alt 替代文字", "图片加载失败或视障用户使用读屏工具时，无法得知图片内容。", "为所有业务图片添加语义明确的 alt 属性。", cur_url, f"count={dom_info['imgsMissingAlt']}")
                if dom_info["unlabeledInputs"] > 0:
                    add_defect("accessibility", "INPUT_MISSING_LABEL", "S4", "P2", f"发现 {dom_info['unlabeledInputs']} 个输入框缺少 label/aria-label 标签", "自动化定位与无障碍读屏工具难以准确识别输入框用途。", "使用 <label for='...'> 或 aria-label 关联输入框。", cur_url, f"count={dom_info['unlabeledInputs']}")
                if dom_info["emptyButtons"] > 0:
                    add_defect("accessibility", "EMPTY_BUTTON_NAME", "S3", "P2", f"发现 {dom_info['emptyButtons']} 个按钮没有文字或可访问名称", "页面上出现空白按钮，用户看不懂点击后会产生什么操作。", "为按钮补充可见文案或 aria-label 属性。", cur_url, f"count={dom_info['emptyButtons']}")
                if dom_info["dupIds"]:
                    add_defect("accessibility", "DUPLICATE_DOM_ID", "S3", "P2", f"发现重复的 DOM id: {', '.join(dom_info['dupIds'][:5])}", "页面里多个元素同名会导致脚本取错节点、表单点击错位。", "确保每个 HTML 元素的 id 在当前页面唯一。", cur_url, str(dom_info["dupIds"][:5]))

                # 5. Collect forms & run non-destructive boundary probe on GET search forms
                for form in dom_info["forms"]:
                    discovered_forms.append({"page": cur_url, **form})
                    if run_form_probes and form["method"] == "GET":
                        text_input = next((i for i in form["inputs"] if i["type"] in ("search", "text") and i["name"]), None)
                        if text_input:
                            marker = "AUTOQA_PROBE_9X"
                            action_url = urljoin(cur_url, form["action"] or "")
                            try:
                                probe_parsed = urlparse(action_url)
                                probe_same_origin = f"{probe_parsed.scheme}://{probe_parsed.netloc}" == origin
                                probe_headers = clean_headers if (clean_headers and probe_same_origin) else None
                                pr = requests.get(action_url, params={text_input["name"]: marker}, headers=probe_headers, timeout=6)
                                reflected = marker in pr.text
                                probe_logs.append(
                                    {
                                        "page": cur_url,
                                        "field": text_input["name"],
                                        "status": pr.status_code,
                                        "reflected_marker": reflected,
                                    }
                                )
                                if pr.status_code >= 500:
                                    add_defect(
                                        "forms_security",
                                        "FORM_PROBE_500",
                                        "S1",
                                        "P0",
                                        f"搜索表单提交边界字符触发 HTTP {pr.status_code}",
                                        "用户在输入框里输入普通测试字符后，服务器直接崩溃报错。",
                                        "检查后端参数解析与异常捕获逻辑，确保返回友好的参数校验提示。",
                                        action_url,
                                        f"param={text_input['name']}, value={marker}, status={pr.status_code}",
                                    )
                            except Exception as exc:
                                probe_logs.append({"page": cur_url, "field": text_input["name"], "error": str(exc)})
                        else:
                            probe_logs.append({"page": cur_url, "note": "跳过无文本字段的 GET 表单"})
                    elif run_form_probes and form["method"] != "GET":
                        probe_logs.append({"page": cur_url, "note": f"安全策略：跳过非幂等 {form['method']} 表单提交（避免产生脏数据）"})

                # 6. Collect same-origin links for BFS & check dead links
                for href in dom_info["links"]:
                    abs_url = urljoin(cur_url, href).split("#")[0]
                    p_abs = urlparse(abs_url)
                    if p_abs.scheme not in ("http", "https"):
                        continue
                    if clean_excludes and _is_excluded(abs_url, clean_excludes):
                        skipped_excluded_links += 1
                        continue
                    same_origin = f"{p_abs.scheme}://{p_abs.netloc}" == origin
                    if same_origin and abs_url not in visited and len(queue) < max_pages * 3:
                        # Avoid crawling pure API/binary files as HTML pages
                        if not any(abs_url.lower().endswith(ext) for ext in (".png", ".jpg", ".svg", ".pdf", ".zip", ".apk")):
                            queue.append(abs_url)
                    if abs_url not in checked_links and len(checked_links) < 20:
                        checked_links.add(abs_url)
                        try:
                            link_headers = clean_headers if (clean_headers and same_origin) else None
                            lr = requests.get(abs_url, headers=link_headers, timeout=5, allow_redirects=True)
                            if lr.status_code >= 400:
                                dead_links.append({"source": cur_url, "url": abs_url, "status": lr.status_code})
                                add_defect(
                                    "links_api",
                                    f"DEAD_LINK_{lr.status_code}",
                                    "S2",
                                    "P1",
                                    f"发现失效死链 (HTTP {lr.status_code}): {abs_url}",
                                    "用户点击页面上的这个按钮或链接会跳转到 404/报错页，体验很差。",
                                    "修正 href 地址指向有效页面，或下线已失效的入口链接。",
                                    abs_url,
                                    f"linked from {cur_url} -> HTTP {lr.status_code}",
                                )
                        except Exception as exc:
                            dead_links.append({"source": cur_url, "url": abs_url, "status": 0, "error": str(exc)})

                pages_report.append(
                    {
                        "url": cur_url,
                        "status": main_status,
                        "title": dom_info["title"],
                        "load_ms": load_ms,
                        "ttfb_ms": dom_info["ttfbMs"],
                        "dom_ready_ms": dom_info["domReadyMs"],
                        "console_errors": len(page_console_errors),
                        "js_errors": len(page_js_errors),
                        "failed_reqs": len(page_failed_reqs),
                        "links_count": len(dom_info["links"]),
                        "forms_count": len(dom_info["forms"]),
                        "screenshot_b64": screenshot_b64,
                    }
                )
                page.close()
        finally:
            context.close()
            browser.close()

    # Record failed API calls as explicit defects
    failed_apis = [a for a in api_calls if a["status"] >= 400]
    for fa in failed_apis:
        sev = "S1" if fa["status"] >= 500 else "S2"
        add_defect(
            "links_api",
            f"API_HTTP_{fa['status']}",
            sev,
            "P0" if sev == "S1" else "P1",
            f"后台接口请求失败 (HTTP {fa['status']}): {fa['method']} {fa['url']}",
            "页面依赖的后台数据接口报错了，会导致列表加载不出来或提交失败。",
            "检查对应后端接口日志、入参校验与数据库连接状态。",
            fa["url"],
            f"page={fa['page']}, method={fa['method']}, status={fa['status']}, elapsed={fa['elapsed_ms']}ms",
        )

    # Calculate per-dimension scores
    dim_scores: Dict[str, int] = {k: 100 for k in DIMENSION_LABELS}
    for d in defects:
        dim = d["dimension"]
        if dim in dim_scores:
            dim_scores[dim] = max(0, dim_scores[dim] - SEVERITY_DEDUCTIONS.get(d["severity"], 5))

    health_score = round(sum(dim_scores.values()) / len(dim_scores), 1)
    s1_count = sum(1 for d in defects if d["severity"] == "S1")
    if health_score >= gate_threshold and s1_count == 0:
        gate_status = "PASS"
    elif health_score >= max(60.0, gate_threshold - 15.0) and s1_count == 0:
        gate_status = "WARN"
    else:
        gate_status = "FAIL"

    api_latencies = [a["elapsed_ms"] for a in api_calls if a["elapsed_ms"] > 0]
    duration_ms = round((time.perf_counter() - t_start) * 1000, 1)

    return {
        "run_id": f"web_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}",
        "target_type": "web",
        "target_label": start_url,
        "browser_engine": browser_engine,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": duration_ms,
        "gate_threshold": gate_threshold,
        "health_score": health_score,
        "gate_status": gate_status,
        "dimension_labels": DIMENSION_LABELS,
        "dimension_scores": dim_scores,
        "summary": {
            "pages_scanned": len(pages_report),
            "apis_captured": len(api_calls),
            "apis_failed": len(failed_apis),
            "api_p50_ms": _percentile(api_latencies, 50),
            "api_p95_ms": _percentile(api_latencies, 95),
            "links_checked": len(checked_links),
            "dead_links": len(dead_links),
            "skipped_excluded_links": skipped_excluded_links,
            "forms_found": len(discovered_forms),
            "defect_count": len(defects),
            "s1_count": s1_count,
            "s2_count": sum(1 for d in defects if d["severity"] == "S2"),
            "s3_count": sum(1 for d in defects if d["severity"] == "S3"),
            "s4_count": sum(1 for d in defects if d["severity"] == "S4"),
        },
        "scan_options": {
            "extra_header_names": sorted(clean_headers.keys()),
            "exclude_patterns": clean_excludes,
        },
        "coverage_note": (
            "本报告由真实无头浏览器自动化巡检生成，覆盖可用性、JS 运行时异常、死链、接口状态与耗时、"
            "HTTP 安全头、Cookie、加载性能、无障碍与 GET 表单边界探针。隐性业务规则（如优惠折扣公式、多角色审批权限矩阵、支付资金闭环）"
            "仍需结合业务 PRD 与人工/专项接口用例验证。"
        ),
        "pages": pages_report,
        "apis": api_calls,
        "dead_links": dead_links,
        "forms": discovered_forms,
        "probe_logs": probe_logs,
        "defects": sorted(defects, key=lambda d: (d["severity"], d["dimension"])),
    }
