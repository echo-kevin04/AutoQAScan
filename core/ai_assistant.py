"""Optional BYO OpenAI-compatible AI deep QA analysis (API key is never persisted)."""

from __future__ import annotations

import json
from typing import Any, Dict

import requests


def _call_llm(base_url: str, api_key: str, model: str, system_prompt: str, user_prompt: str, timeout: int = 50) -> str:
    if not (api_key or "").strip():
        raise ValueError("未填写 API Key。前 5 个页签的全部真实扫描、用例生成与脚本导出均无需 Key；绑定任意 OpenAI 兼容 API Key 后可解锁 AI 深度分析。")
    endpoint = (base_url or "https://api.deepseek.com/v1").rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint += "/chat/completions"
    resp = requests.post(
        endpoint,
        headers={
            "Authorization": f"Bearer {api_key.strip()}",
            "Content-Type": "application/json",
        },
        json={
            "model": (model or "deepseek-chat").strip(),
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
        },
        timeout=timeout,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"AI 接口错误 HTTP {resp.status_code}: {resp.text[:300]}")
    data = resp.json()
    return str(data["choices"][0]["message"]["content"]).strip()


def ai_deep_qa_analysis(
    scan_result: Dict[str, Any],
    api_key: str,
    base_url: str = "https://api.deepseek.com/v1",
    model: str = "deepseek-chat",
) -> Dict[str, Any]:
    """Produce executive summary, defect root-cause analysis, and business-flow test case ideas."""
    compact = {
        "target_type": scan_result.get("target_type"),
        "target_label": scan_result.get("target_label"),
        "health_score": scan_result.get("health_score"),
        "gate_status": scan_result.get("gate_status"),
        "summary": scan_result.get("summary"),
        "dimension_scores": scan_result.get("dimension_scores"),
        "defects": [
            {
                "id": d["id"],
                "severity": d["severity"],
                "title": d["title"],
                "location": d["location"],
                "evidence": d["evidence"],
            }
            for d in (scan_result.get("defects") or [])[:20]
        ],
    }
    if scan_result.get("target_type") == "web":
        compact["pages"] = [
            {"url": p["url"], "title": p["title"], "status": p["status"], "load_ms": p["load_ms"]}
            for p in (scan_result.get("pages") or [])
        ]
        compact["apis"] = (scan_result.get("apis") or [])[:15]
    else:
        compact["apk_meta"] = scan_result.get("apk_meta")
        compact["risky_permissions"] = scan_result.get("risky_permissions")

    system_prompt = (
        "你是资深软件测试架构师。请严格基于用户提供的真实自动化巡检结果，输出清晰、接地气、可落地的中文 Markdown 报告，包含 3 部分：\n"
        "1. 面向领导与产品的大白话上线结论（是否建议发版、最紧迫的 3 个风险）\n"
        "2. 真实缺陷根因分析与研发修复建议\n"
        "3. 基于当前真实页面/接口或 APK 权限补充 5 条高阶业务场景测试用例（状态迁移、越权、异常弱网）"
    )
    report = _call_llm(
        base_url=base_url,
        api_key=api_key,
        model=model,
        system_prompt=system_prompt,
        user_prompt=json.dumps(compact, ensure_ascii=False, indent=2),
    )
    return {"ok": True, "report_markdown": report}
