# AutoQAScan · Web 与 APK 自动化质量巡检与测试平台

[![CI Tests](https://github.com/echo-kevin04/AutoQAScan/actions/workflows/ci.yml/badge.svg)](https://github.com/echo-kevin04/AutoQAScan/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Playwright](https://img.shields.io/badge/Playwright-Real%20Browser-2EAD33)
![Bilingual](https://img.shields.io/badge/UI-English%20%2F%20中文-2563EB)
![License: MIT](https://img.shields.io/badge/License-MIT-059669)

[English](README.md) · [简体中文](README_ZH.md)

---

## 大白话速懂版（30 秒看明白它能干嘛）

界面默认英文，右上角点 `中文` 即可切换为简体中文。假设开发发来一个**新网站网址**或**安卓安装包 `.apk`**：

1. **填入网址或拖入 `.apk`**（也可直接点击页面内置的「一键体验」按钮）。
2. **系统自动完成体检**：
   - 测网站：在后台打开真实浏览器逐页检查白屏、报错、死链、接口状态与耗时、加载性能、安全响应头与无障碍标签，并保存实拍截图。
   - 测 APK：无需手机或 `adb`，直接解析二进制 `AndroidManifest.xml` 与 `DEX` 字符串，检查 `debuggable`、`allowBackup`、`usesCleartextTraffic`、敏感权限、未保护暴露组件及硬编码内网 IP/明文接口。
3. **直接拿走报告与自动化资产**：支持导出 Excel 测试用例、CSV、可直接运行的 Pytest 回归脚本（`.py`）与独立 HTML 报告。
4. **填不填 AI Key 都能用**：前 5 个页签 100% 离线可用；绑定 OpenAI 兼容 API Key 后可解锁基于真实证据的深度分析与业务用例补充。

## 界面预览

| Web 自动化巡检与质量门禁总览 | APK 二进制静态安检与组件剖析 |
| :---: | :---: |
| ![AutoQAScan Web 巡检](docs/screenshots/autoqascan_web.png) | ![AutoQAScan APK 体检](docs/screenshots/autoqascan_apk.png) |

## 快速启动

```bash
pip install -r requirements.txt
python server.py --port 8790
```

## 无头 CI/CD 命令行（`v1.1.0`）

无需启动网页界面，直接接入 GitHub Actions / GitLab CI / Jenkins 作为发布质量门禁：

```bash
# Web 巡检（支持同源自定义请求头、排除路径、JUnit XML / JSON / HTML 报告）
python cli.py web https://staging.example.com \
  --max-pages 6 --threshold 90 \
  --header "X-QA-Env: staging" \
  --exclude "/logout" --exclude "/signout" \
  --lang zh --junit reports/web.xml --json reports/web.json --html reports/web.html

# APK 静态安检（加 --demo 可直接扫描内置演示包）
python cli.py apk path/to/app.apk --threshold 90 --junit reports/apk.xml --json reports/apk.json
```

- 退出码：`PASS` 返回 `0`（`WARN` 默认返回 `0`，加 `--fail-on-warn` 时返回 `1`），`FAIL` 返回 `1`，参数或执行错误返回 `2`。
- 自定义请求头仅发往同源地址，且敏感头值不会落盘写入 SQLite 或导出报告。
- 导出报告与用例（`html` / `csv` / `xlsx` / `junit`）已支持跟随界面语言切换英文（默认）与中文。

## 运行测试

```bash
pytest -v
```
