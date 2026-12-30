(function () {
  "use strict";

  const state = {
    currentRun: null,
    sevFilter: "ALL",
    runsHistory: [],
    aiCfg: {
      base_url: localStorage.getItem("autoqa_ai_url") || "https://api.deepseek.com/v1",
      model: localStorage.getItem("autoqa_ai_model") || "deepseek-chat",
      api_key: localStorage.getItem("autoqa_ai_key") || "",
    },
  };

  function $(id) { return document.getElementById(id); }
  function esc(v) {
    return String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.hidden = true; }, 2600);
  }
  function setProgress(active, text) {
    $("scan-progress").hidden = !active;
    if (text) $("scan-progress-text").textContent = text;
    $("btn-scan-web").disabled = active;
    $("btn-demo-web").disabled = active;
    $("btn-demo-apk").disabled = active;
  }

  async function apiJson(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json();
    if (!res.ok || data.ok === false) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function switchTab(tab) {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `panel-${tab}`));
  }

  function renderRun(run) {
    state.currentRun = run;
    $("workspace").hidden = false;

    const gate = run.gate_status || "FAIL";
    const gb = $("res-gate-badge");
    gb.className = `gate-badge ${gate}`;
    gb.textContent = `${gate} · ${run.health_score} 分`;

    $("res-title").textContent = run.target_label;
    $("res-meta").textContent = `类型: ${run.target_type.toUpperCase()} · 运行耗时: ${run.duration_ms} ms · 门禁阈值: ${run.gate_threshold} 分 · ID: ${run.run_id}`;

    // KPIs
    const s = run.summary || {};
    const kpis = run.target_type === "web"
      ? [
          ["抓取页面数", s.pages_scanned ?? 0],
          ["捕获 API 数", `${s.apis_captured ?? 0} (失败 ${s.apis_failed ?? 0})`],
          ["API P95 耗时", `${s.api_p95_ms ?? 0} ms`],
          ["检查链接 / 死链", `${s.links_checked ?? 0} / ${s.dead_links ?? 0}`],
          ["检出缺陷数", s.defect_count ?? 0],
          ["生成测试用例", s.case_count ?? 0],
        ]
      : [
          ["包名", s.package || "-"],
          ["版本 / targetSdk", `${s.version_name || "-"} / SDK ${s.target_sdk ?? "-"}`],
          ["包体大小", `${s.apk_size_mb ?? 0} MB`],
          ["敏感权限数", s.dangerous_permissions ?? 0],
          ["未保护暴露组件", s.exposed_components ?? 0],
          ["检出缺陷数", s.defect_count ?? 0],
        ];
    $("overview-kpis").innerHTML = kpis
      .map(([lbl, val]) => `<div class="kpi-card"><div class="kpi-label">${esc(lbl)}</div><div class="kpi-val">${esc(val)}</div></div>`)
      .join("");

    // Dimension bars
    const dLabels = run.dimension_labels || {};
    const dScores = run.dimension_scores || {};
    $("dim-bars").innerHTML = Object.entries(dScores)
      .map(([k, v]) => {
        const cls = v >= 90 ? "ok" : v >= 70 ? "warn" : "err";
        return `<div class="dim-row">
          <span>${esc(dLabels[k] || k)}</span>
          <div class="bar-bg"><div class="bar-fill ${cls}" style="width:${v}%"></div></div>
          <strong>${v}</strong>
        </div>`;
      })
      .join("");

    $("coverage-note").textContent = run.coverage_note || "";
    $("severity-summary").innerHTML = [
      ["S1", s.s1_count ?? 0, "致命"],
      ["S2", s.s2_count ?? 0, "严重"],
      ["S3", s.s3_count ?? 0, "一般"],
      ["S4", s.s4_count ?? 0, "建议"],
    ]
      .map(([sev, cnt, lbl]) => `<span class="sev-pill sev-${sev}">${sev} ${lbl}: ${cnt}</span>`)
      .join("");

    // Screenshots
    const shots = (run.pages || []).filter((p) => p.screenshot_b64);
    if (shots.length) {
      $("shots-card").hidden = false;
      $("shots-grid").innerHTML = shots
        .map((p) => `<div class="shot-item"><img src="data:image/png;base64,${p.screenshot_b64}" alt="${esc(p.url)}" /><div class="shot-caption">${esc(p.url)} · HTTP ${p.status} · ${p.load_ms} ms</div></div>`)
        .join("");
    } else {
      $("shots-card").hidden = true;
    }

    renderDefects();
    renderDetails(run);
    renderCasesAndScript(run);
    $("ai-output").hidden = true;
  }

  function renderDefects() {
    const run = state.currentRun;
    if (!run) return;
    const kw = ($("defect-search").value || "").trim().toLowerCase();
    const list = (run.defects || []).filter((d) => {
      if (state.sevFilter !== "ALL" && d.severity !== state.sevFilter) return false;
      if (!kw) return true;
      return (
        d.title.toLowerCase().includes(kw) ||
        d.plain_explain.toLowerCase().includes(kw) ||
        d.location.toLowerCase().includes(kw)
      );
    });
    const wrap = $("defect-list");
    if (!list.length) {
      wrap.innerHTML = `<div class="card muted" style="text-align:center;padding:24px;">当前筛选条件下无缺陷记录。</div>`;
      return;
    }
    const labels = run.dimension_labels || {};
    wrap.innerHTML = list
      .map(
        (d) => `<div class="defect-card ${esc(d.severity)}">
          <div class="defect-head">
            <div><span class="sev-pill sev-${esc(d.severity)}">${esc(d.severity)} · ${esc(d.priority)}</span> <strong style="margin-left:6px;">${esc(d.id)} ${esc(d.title)}</strong></div>
            <span class="muted">${esc(labels[d.dimension] || d.dimension)}</span>
          </div>
          <div class="defect-plain"><strong>大白话说明：</strong>${esc(d.plain_explain)}</div>
          <div class="defect-fix"><strong>开发怎么改：</strong>${esc(d.fix_advice)}</div>
          <div class="defect-ev">位置：${esc(d.location)} | 证据：${esc(d.evidence)}</div>
        </div>`
      )
      .join("");
  }

  function renderDetails(run) {
    const wrap = $("details-content");
    if (run.target_type === "web") {
      const pageRows = (run.pages || [])
        .map((p) => `<tr><td>${esc(p.url)}</td><td>${p.status}</td><td>${esc(p.title)}</td><td>${p.ttfb_ms} ms</td><td>${p.load_ms} ms</td><td>${p.js_errors} / ${p.console_errors}</td><td>${p.links_count}</td></tr>`)
        .join("");
      const apiRows = (run.apis || [])
        .map((a) => `<tr><td><strong>${esc(a.method)}</strong></td><td>${esc(a.url)}</td><td class="${a.status >= 400 ? "st-FAIL" : "st-PASS"}">${a.status}</td><td>${a.elapsed_ms} ms</td><td>${esc(a.content_type)}</td></tr>`)
        .join("") || `<tr><td colspan="5" class="muted">未拦截到 XHR / Fetch 接口请求</td></tr>`;
      wrap.innerHTML = `
        <div class="card">
          <div class="card-title" style="margin-bottom:8px;">已爬取页面明细 (${(run.pages || []).length} 页)</div>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>URL</th><th>状态</th><th>标题</th><th>TTFB</th><th>Load</th><th>JS / Console 报错</th><th>链接数</th></tr></thead><tbody>${pageRows}</tbody></table></div>
        </div>
        <div class="card">
          <div class="card-title" style="margin-bottom:8px;">自动拦截的后台接口明细 (${(run.apis || []).length} 条)</div>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>方法</th><th>接口地址</th><th>状态码</th><th>耗时</th><th>类型</th></tr></thead><tbody>${apiRows}</tbody></table></div>
        </div>
      `;
    } else {
      const sz = run.size_breakdown || {};
      const total = Math.max(1, Object.values(sz).reduce((a, b) => a + b, 0));
      const pct = (v) => ((v / total) * 100).toFixed(1);
      const perms = (run.risky_permissions || [])
        .map((p) => `<tr><td><code>${esc(p.permission)}</code></td><td>${esc(p.label)}</td></tr>`)
        .join("") || `<tr><td colspan="2" class="muted">未检测到敏感危险权限</td></tr>`;
      const comps = ((run.apk_meta || {}).components || [])
        .map((c) => `<tr><td>${esc(c.kind)}</td><td><code>${esc(c.name)}</code></td><td>${esc(c.exported)}</td><td>${esc(c.permission || "无")}</td><td>${c.is_launcher ? "是" : "否"}</td></tr>`)
        .join("");
      const dex = run.dex_scan || {};
      wrap.innerHTML = `
        <div class="card">
          <div class="card-title">包体体积结构拆解</div>
          <div class="size-bar">
            <div class="sz-dex" style="width:${pct(sz.dex || 0)}%" title="DEX"></div>
            <div class="sz-so" style="width:${pct(sz.native_so || 0)}%" title="Native SO"></div>
            <div class="sz-res" style="width:${pct(sz.resources || 0)}%" title="Resources"></div>
            <div class="sz-assets" style="width:${pct(sz.assets || 0)}%" title="Assets"></div>
            <div class="sz-other" style="width:${pct(sz.other || 0)}%" title="Other"></div>
          </div>
          <div class="muted">DEX: ${pct(sz.dex || 0)}% · Native(.so): ${pct(sz.native_so || 0)}% · 资源(res): ${pct(sz.resources || 0)}% · Assets: ${pct(sz.assets || 0)}% · 其它: ${pct(sz.other || 0)}%</div>
        </div>
        <div class="grid-2">
          <div class="card">
            <div class="card-title" style="margin-bottom:8px;">敏感危险权限清单</div>
            <div class="table-wrap"><table class="data-table"><thead><tr><th>权限名</th><th>说明</th></tr></thead><tbody>${perms}</tbody></table></div>
          </div>
          <div class="card">
            <div class="card-title" style="margin-bottom:8px;">DEX 明文接口 / 内网 IP / 密钥扫描</div>
            <div class="note-box"><strong>明文 HTTP 地址：</strong>${esc((dex.http_urls || []).join(", ") || "无")}</div>
            <div class="note-box"><strong>内网测试 IP：</strong>${esc((dex.private_ips || []).join(", ") || "无")}</div>
            <div class="note-box"><strong>疑似硬编码密钥：</strong>${esc((dex.secret_hits || []).join(", ") || "无")}</div>
          </div>
        </div>
        <div class="card">
          <div class="card-title" style="margin-bottom:8px;">Android 四大组件声明清单</div>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>类型</th><th>组件类名</th><th>exported</th><th>保护权限</th><th>启动页</th></tr></thead><tbody>${comps}</tbody></table></div>
        </div>
      `;
    }
  }

  function renderCasesAndScript(run) {
    const cases = run.test_cases || [];
    $("case-count-label").textContent = `共 ${cases.length} 条`;
    $("cases-table").querySelector("tbody").innerHTML = cases
      .map(
        (c) => `<tr>
          <td>${esc(c.case_id)}</td>
          <td>${esc(c.priority)}</td>
          <td>${esc(c.module)}</td>
          <td>${esc(c.title)}</td>
          <td>${esc(c.actual)}</td>
          <td class="st-${esc(c.status)}">${esc(c.status)}</td>
          <td>${esc(c.plain_note)}</td>
        </tr>`
      )
      .join("");
    $("pytest-script-box").textContent = run.pytest_script || "";
  }

  async function refreshHistory() {
    try {
      const data = await apiJson("/api/runs");
      state.runsHistory = data.runs || [];
      const tbody = $("history-table").querySelector("tbody");
      tbody.innerHTML = state.runsHistory
        .map(
          (r) => `<tr>
            <td><input type="checkbox" class="diff-pick" value="${esc(r.run_id)}" /></td>
            <td><code>${esc(r.run_id)}</code></td>
            <td>${esc(r.target_type.toUpperCase())}</td>
            <td>${esc(r.target_label)}</td>
            <td>${r.health_score}</td>
            <td><span class="gate-badge ${esc(r.gate_status)}" style="font-size:11px;padding:2px 8px;">${esc(r.gate_status)}</span></td>
            <td>${(r.summary || {}).defect_count ?? 0}</td>
            <td>${esc((r.created_at || "").slice(0, 19).replace("T", " "))}</td>
            <td><button class="btn btn-outline btn-sm" data-open-run="${esc(r.run_id)}">查看</button></td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("[data-open-run]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const detail = await apiJson(`/api/runs/${btn.dataset.openRun}`);
          renderRun(detail.run);
          switchTab("overview");
        });
      });
    } catch (_e) {}
  }

  function parseExtraHeaders() {
    const raw = ($("web-extra-headers")?.value || "").trim();
    if (!raw) return {};
    const out = {};
    raw.split(/\r?\n/).forEach((line) => {
      const idx = line.indexOf(":");
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k && v) out[k] = v;
      }
    });
    return out;
  }

  function parseExcludePatterns() {
    const raw = ($("web-exclude-patterns")?.value || "").trim();
    if (!raw) return [];
    return raw.split(",").map((s) => s.trim()).filter(Boolean);
  }

  async function runWebScan(url) {
    setProgress(true, `正在启动无头浏览器深度巡检 ${url} ...`);
    try {
      const extraHeaders = parseExtraHeaders();
      const excludePatterns = parseExcludePatterns();
      const data = await apiJson("/api/scan/web", {
        method: "POST",
        body: JSON.stringify({
          url,
          max_pages: Number($("web-max-pages").value),
          gate_threshold: Number($("web-threshold").value),
          run_form_probes: $("web-form-probes").checked,
          extra_headers: Object.keys(extraHeaders).length ? extraHeaders : undefined,
          exclude_patterns: excludePatterns.length ? excludePatterns : undefined,
        }),
      });
      renderRun(data.run);
      switchTab("overview");
      await refreshHistory();
      toast(`巡检完成：${data.run.gate_status} (${data.run.health_score} 分)`);
    } catch (err) {
      toast(`巡检失败：${err.message}`);
    } finally {
      setProgress(false);
    }
  }

  async function runDemoApk() {
    setProgress(true, "正在解析内置演示 APK 二进制 Manifest 与 DEX 字符串...");
    try {
      const data = await apiJson("/api/scan/demo-apk", {
        method: "POST",
        body: JSON.stringify({ gate_threshold: Number($("web-threshold").value) }),
      });
      renderRun(data.run);
      switchTab("overview");
      await refreshHistory();
      toast(`APK 剖析完成：${data.run.gate_status} (${data.run.health_score} 分)`);
    } catch (err) {
      toast(`APK 分析失败：${err.message}`);
    } finally {
      setProgress(false);
    }
  }

  async function runApkUpload(file) {
    if (!file) return;
    setProgress(true, `正在解析 ${file.name} ...`);
    try {
      const b64 = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(new Error("读取 APK 文件失败"));
        reader.readAsDataURL(file);
      });
      const data = await apiJson("/api/scan/apk", {
        method: "POST",
        body: JSON.stringify({
          filename: file.name,
          content_base64: b64,
          gate_threshold: Number($("web-threshold").value),
        }),
      });
      renderRun(data.run);
      switchTab("overview");
      await refreshHistory();
      toast(`APK 剖析完成：${file.name}`);
    } catch (err) {
      toast(`APK 分析失败：${err.message}`);
    } finally {
      setProgress(false);
    }
  }

  async function downloadExport(fmt) {
    if (!state.currentRun) return;
    try {
      const activeLang = localStorage.getItem("autoqascan_lang") === "zh" ? "zh" : "en";
      const res = await fetch(`/api/runs/${state.currentRun.run_id}/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ format: fmt, lang: activeLang }),
      });
      if (!res.ok) throw new Error(`导出失败 HTTP ${res.status}`);
      const extMap = { pytest: "py", junit: "xml", json: "json", xlsx: "xlsx", csv: "csv", html: "html" };
      const ext = extMap[fmt] || fmt;
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `autoqascan_${state.currentRun.run_id}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast(`已导出 ${a.download}`);
    } catch (err) {
      toast(err.message);
    }
  }

  async function runDiff() {
    const picked = Array.from(document.querySelectorAll(".diff-pick:checked")).map((c) => c.value);
    if (picked.length !== 2) {
      toast("请刚好勾选 2 条历史记录进行回归对比");
      return;
    }
    try {
      const data = await apiJson("/api/runs/diff", {
        method: "POST",
        body: JSON.stringify({ base_run_id: picked[1], target_run_id: picked[0] }),
      });
      const d = data.diff;
      const box = $("diff-output");
      box.hidden = false;
      box.innerHTML = `
        <div class="card-title">回归对比结果：${esc(d.gate_transition)}（健康分变化：${d.score_delta >= 0 ? "+" : ""}${d.score_delta}）</div>
        <div class="kpi-row" style="margin-top:10px;">
          <div class="kpi-card"><div class="kpi-label">新增缺陷 (New)</div><div class="kpi-val" style="color:var(--err);">${d.new_defects.length}</div></div>
          <div class="kpi-card"><div class="kpi-label">已修复缺陷 (Fixed)</div><div class="kpi-val" style="color:var(--ok);">${d.fixed_defects.length}</div></div>
          <div class="kpi-card"><div class="kpi-label">持续存在 (Persistent)</div><div class="kpi-val">${d.persistent_defects.length}</div></div>
        </div>
      `;
    } catch (err) {
      toast(`对比失败：${err.message}`);
    }
  }

  async function runAiAnalyze() {
    if (!state.currentRun) return;
    if (!state.aiCfg.api_key) {
      $("ai-modal").hidden = false;
      toast("请先绑定 OpenAI 兼容 API Key");
      return;
    }
    $("btn-run-ai").disabled = true;
    $("btn-run-ai").textContent = "分析中...";
    try {
      const data = await apiJson(`/api/runs/${state.currentRun.run_id}/ai-analyze`, {
        method: "POST",
        body: JSON.stringify(state.aiCfg),
      });
      $("ai-output").hidden = false;
      $("ai-output").textContent = data.report_markdown || "";
    } catch (err) {
      toast(`AI 分析失败：${err.message}`);
    } finally {
      $("btn-run-ai").disabled = false;
      $("btn-run-ai").textContent = "生成 AI 深度分析";
    }
  }

  function bindEvents() {
    document.querySelectorAll(".mode-btn").forEach((b) => {
      b.addEventListener("click", () => {
        document.querySelectorAll(".mode-btn").forEach((x) => x.classList.remove("active"));
        document.querySelectorAll(".mode-panel").forEach((p) => p.classList.remove("active"));
        b.classList.add("active");
        $(`mode-${b.dataset.mode}`).classList.add("active");
      });
    });
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.addEventListener("click", () => switchTab(b.dataset.tab));
    });
    $("btn-scan-web").addEventListener("click", () => {
      const url = $("web-url").value.trim();
      if (!url) { toast("请输入网址或点击「一键体验：扫描内置电商靶场」"); return; }
      runWebScan(url);
    });
    $("btn-demo-web").addEventListener("click", () => {
      const demoUrl = `${window.location.origin}/demo-target/`;
      $("web-url").value = demoUrl;
      runWebScan(demoUrl);
    });
    $("btn-demo-apk").addEventListener("click", runDemoApk);
    $("btn-pick-apk").addEventListener("click", () => $("apk-input").click());
    $("apk-input").addEventListener("change", (e) => runApkUpload(e.target.files[0]));
    const dz = $("apk-dropzone");
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => { e.preventDefault(); dz.classList.remove("dragover"); runApkUpload(e.dataTransfer.files[0]); });

    $("sev-filters").querySelectorAll(".chip").forEach((c) => {
      c.addEventListener("click", () => {
        $("sev-filters").querySelectorAll(".chip").forEach((x) => x.classList.remove("active"));
        c.classList.add("active");
        state.sevFilter = c.dataset.sev;
        renderDefects();
      });
    });
    $("defect-search").addEventListener("input", renderDefects);
    document.querySelectorAll("[data-export]").forEach((b) => {
      b.addEventListener("click", () => downloadExport(b.dataset.export));
    });
    $("btn-copy-script").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("pytest-script-box").textContent || "");
        toast("已复制 Pytest 回归脚本");
      } catch { toast("复制失败，请手动复制"); }
    });
    $("btn-run-diff").addEventListener("click", runDiff);
    $("btn-run-ai").addEventListener("click", runAiAnalyze);

    // AI Modal
    $("btn-open-ai").addEventListener("click", () => {
      $("ai-url").value = state.aiCfg.base_url;
      $("ai-model").value = state.aiCfg.model;
      $("ai-key").value = state.aiCfg.api_key;
      $("ai-modal").hidden = false;
    });
    $("btn-close-ai").addEventListener("click", () => { $("ai-modal").hidden = true; });
    $("btn-save-ai").addEventListener("click", () => {
      state.aiCfg.base_url = $("ai-url").value.trim() || "https://api.deepseek.com/v1";
      state.aiCfg.model = $("ai-model").value.trim() || "deepseek-chat";
      state.aiCfg.api_key = $("ai-key").value.trim();
      localStorage.setItem("autoqa_ai_url", state.aiCfg.base_url);
      localStorage.setItem("autoqa_ai_model", state.aiCfg.model);
      localStorage.setItem("autoqa_ai_key", state.aiCfg.api_key);
      $("ai-modal").hidden = true;
      toast("AI 配置已保存（仅存当前浏览器）");
    });
    $("btn-clear-ai").addEventListener("click", () => {
      state.aiCfg.api_key = "";
      localStorage.removeItem("autoqa_ai_key");
      $("ai-key").value = "";
      toast("已清除 API Key");
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    refreshHistory();
  });
})();
