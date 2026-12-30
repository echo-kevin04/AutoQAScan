(function () {
  "use strict";

  const KEY = "autoqascan_lang";
  let lang = localStorage.getItem(KEY) === "zh" ? "zh" : "en";

  const ZH_TO_EN = [
    ["AutoQAScan · Web 与 APK 自动化质量巡检平台", "AutoQAScan · Web & APK Automated QA Inspection Platform"],
    ["Web 真实浏览器自动化巡检 · APK 二进制静态安检 · 大白话缺陷单 · Pytest 脚本生成", "Headless Browser Crawler · Binary APK Security Audit · Plain-Language Bugs · Pytest Generator"],
    ["查看内置练习靶场", "Open Practice Target"],
    ["AI 设置（选填 Key）", "AI Settings (Optional)"],
    ["输入网址或上传 .apk 安装包（也可用内置靶场一键体验）", "Enter a URL or upload an .apk (or try the built-in demos)"],
    ["系统自动启动真实浏览器 / 二进制解析器跑完 6 大维度检查", "Real headless browser / binary parser executes 6-dimension checks"],
    ["看大白话缺陷单与实拍截图，一键导出 Excel 用例 / Pytest 脚本 / HTML 报告", "Review defects + screenshots; export Excel cases, Pytest script & HTML report"],
    ["网站 URL 自动化巡检", "Web URL Automated Scan"],
    ["安卓 APK 安装包体检", "Android APK Audit"],
    ["输入以 http:// 或 https:// 开头的网址，例如 http://127.0.0.1:8790/demo-target/", "Enter an http:// or https:// URL, e.g. http://127.0.0.1:8790/demo-target/"],
    ["开始深度巡检", "Start Scan"],
    ["一键体验：扫描内置电商靶场", "Demo: Scan Built-in Storefront"],
    ["最大抓取页数", "Max Pages"],
    ["发布门禁阈值", "Gate Threshold"],
    ["启用安全边界探针（仅测 GET 搜索表单，不乱提交增删改）", "Enable safe GET form boundary probes (skips mutating POST forms)"],
    ["高级选项：自定义请求头与忽略路径", "Advanced: Custom Headers & Exclude Patterns"],
    ["自定义请求头（仅发往同源，不保存明文）", "Custom HTTP Headers (same-origin only, values not saved)"],
    ["每行一条 Header: Value（仅发往同源，不保存明文），例如 X-QA-Env: staging", "One Header: Value per line (same-origin only, not persisted), e.g. X-QA-Env: staging"],
    ["忽略路径 / URL 规则", "Exclude URL / Path Patterns"],
    ["逗号分隔忽略路径，例如 /logout, /signout", "Comma-separated paths/globs to skip, e.g. /logout, /signout"],
    ["导出 JUnit XML", "Export JUnit XML"],
    ["导出 JSON", "Export JSON"],
    ["拖拽 .apk 安装包到此，或点击选择文件（无需连接手机或安装 adb）", "Drag & drop an .apk file here, or choose a file (no device or adb required)"],
    ["纯 Python 解析二进制 AndroidManifest.xml、权限、组件暴露面、签名与 DEX 明文接口/内网 IP", "Pure-Python binary AndroidManifest.xml, permissions, exported components, signature & DEX leak scan"],
    ["选择 .apk 文件", "Select .apk"],
    ["一键体验：剖析内置演示 APK", "Demo: Inspect Built-in APK"],
    ["导出 Excel 用例", "Export Excel"],
    ["导出 CSV", "Export CSV"],
    ["下载 Pytest 脚本", "Download Pytest"],
    ["导出 HTML 报告", "Export HTML"],
    ["质量门禁总览", "Gate Overview"],
    ["缺陷清单（大白话 + 证据）", "Defects & Evidence"],
    ["页面与接口监控 / APK 剖析", "Pages/APIs or APK Details"],
    ["测试用例与 Pytest 脚本", "Cases & Pytest Script"],
    ["历史记录与回归 Diff", "History & Regression Diff"],
    ["AI 深度分析（选填 Key）", "AI Deep Analysis"],
    ["六大质量维度评分（满分 100）", "6-Dimension Quality Scores (/100)"],
    ["客观测试边界说明（自动化能测什么 / 不能测什么）", "Automated Coverage Boundary (What Is / Is Not Covered)"],
    ["页面实拍截图证据（真实无头浏览器渲染）", "Captured Page Screenshots (Headless Browser)"],
    ["自动生成的结构化测试用例（带真实执行结果）", "Generated Structured Test Cases (Executed Results)"],
    ["可直接本地运行的 Pytest + Playwright 回归脚本", "Runnable Pytest + Playwright Regression Script"],
    ["复制脚本", "Copy Script"],
    ["本地 SQLite 扫描历史与回归对比 (Regression Diff)", "Local SQLite Scan History & Regression Diff"],
    ["勾选任意 2 次扫描记录，对比「新增缺陷 / 已修复缺陷 / 健康分变化」。", "Select any 2 runs to compare new, fixed, and persistent defects."],
    ["对比选中记录", "Diff Selected Runs"],
    ["AI 深度根因分析与高阶业务用例拓展", "AI Root-Cause Analysis & Scenario Expansion"],
    ["前 5 个页签均已离线完成真实检测；绑定 OpenAI 兼容 API Key 后，基于真实抓取数据补充状态迁移/越权业务场景与面向领导的发版建议。", "Tabs 1-5 run 100% offline. Bind an OpenAI-compatible key to generate root-cause analysis and domain test scenarios from real evidence."],
    ["生成 AI 深度分析", "Run AI Analysis"],
    ["AI 接口配置（选填，不落盘保存到服务器）", "AI Settings (Optional, never saved on server)"],
    ["清除", "Clear"],
    ["保存", "Save"],
    ["全部", "All"],
    ["S1 致命", "S1 Critical"],
    ["S2 严重", "S2 High"],
    ["S3 一般", "S3 Medium"],
    ["S4 建议", "S4 Low"],
    ["筛选缺陷标题或位置...", "Filter defect title or URL..."],
    ["大白话说明：", "Plain impact: "],
    ["开发怎么改：", "Fix advice: "],
    ["抓取页面数", "Pages Scanned"],
    ["捕获 API 数", "APIs Captured"],
    ["API P95 耗时", "API P95 Latency"],
    ["检查链接 / 死链", "Links / Dead"],
    ["检出缺陷数", "Defects Found"],
    ["生成测试用例", "Test Cases"],
    ["包名", "Package"],
    ["包体大小", "APK Size"],
    ["敏感权限数", "Dangerous Perms"],
    ["未保护暴露组件", "Exposed Components"],
    ["稳定性与可用性", "Stability"],
    ["链接与接口健康", "Links & API"],
    ["表单边界与安全探针", "Form Probes"],
    ["HTTP 安全头与 Cookie", "HTTP Security"],
    ["页面加载性能", "Performance"],
    ["无障碍与交互规范", "Accessibility"],
    ["打包与安全开关", "Manifest Config"],
    ["敏感权限最小化", "Permissions"],
    ["组件暴露防越权", "Components"],
    ["硬编码与明文接口", "Secrets & HTTP"],
    ["安装包签名完整性", "Signature"],
    ["包体结构与体积", "Size Hygiene"],
    ["历史扫描记录", "Scan History"],
    ["编号", "ID"],
    ["优先级", "Priority"],
    ["模块", "Module"],
    ["标题", "Title"],
    ["实际结果", "Actual"],
    ["状态", "Status"],
    ["大白话说明", "Notes"],
    ["查看", "Open"],
    [" 分", " pts"],
  ].sort((a, b) => b[0].length - a[0].length);

  const origText = new WeakMap();
  const origPh = new WeakMap();
  let busy = false;

  function toEn(s) {
    let out = s;
    for (let i = 0; i < ZH_TO_EN.length; i++) {
      const [zh, en] = ZH_TO_EN[i];
      if (out.includes(zh)) out = out.split(zh).join(en);
    }
    return out;
  }

  function apply(root) {
    if (!root || busy) return;
    busy = true;
    try {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
      let node;
      while ((node = walker.nextNode())) {
        const p = node.parentElement;
        if (!p || p.id === "autoqascan-lang-btn") continue;
        const tag = p.tagName;
        if (tag === "SCRIPT" || tag === "STYLE" || tag === "PRE" || tag === "CODE" || tag === "TEXTAREA") continue;
        const cur = node.nodeValue;
        if (!cur || !cur.trim()) continue;
        if (!origText.has(node)) origText.set(node, cur);
        const base = origText.get(node);
        const next = lang === "en" ? toEn(base) : base;
        if (next !== cur) node.nodeValue = next;
      }
      document.querySelectorAll("input[placeholder], textarea[placeholder]").forEach((inp) => {
        const cur = inp.getAttribute("placeholder") || "";
        if (!origPh.has(inp)) origPh.set(inp, cur);
        const base = origPh.get(inp);
        const next = lang === "en" ? toEn(base) : base;
        if (next !== cur) inp.setAttribute("placeholder", next);
      });
      document.title = lang === "en"
        ? "AutoQAScan · Web & APK Automated QA Inspection Platform"
        : "AutoQAScan · Web 与 APK 自动化质量巡检平台";
      document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
      const btn = document.getElementById("autoqascan-lang-btn");
      if (btn) btn.textContent = lang === "en" ? "中文" : "EN";
    } finally {
      busy = false;
    }
  }

  function mountToggle() {
    const actions = document.querySelector(".topbar-actions");
    if (!actions || document.getElementById("autoqascan-lang-btn")) return;
    const btn = document.createElement("button");
    btn.id = "autoqascan-lang-btn";
    btn.type = "button";
    btn.className = "btn btn-ghost btn-sm";
    btn.textContent = lang === "en" ? "中文" : "EN";
    btn.addEventListener("click", () => {
      lang = lang === "en" ? "zh" : "en";
      localStorage.setItem(KEY, lang);
      apply(document.body);
    });
    actions.appendChild(btn);
  }

  document.addEventListener("DOMContentLoaded", () => {
    mountToggle();
    apply(document.body);
    let t = null;
    new MutationObserver(() => {
      if (busy) return;
      clearTimeout(t);
      t = setTimeout(() => apply(document.body), 40);
    }).observe(document.body, { childList: true, subtree: true, characterData: true });
  });
})();
