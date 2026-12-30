"""Built-in safe local QA practice web application served at /demo-target/.

Intentionally contains realistic, reproducible web defects so any user or
interviewer can click one button and watch AutoQAScan's Playwright engine catch:
- An uncaught console.error on checkout
- A failing 500 JSON API (/demo-target/api/inventory)
- A dead internal link (/demo-target/broken-promo -> 404)
- Missing img[alt] and unlabeled form input (accessibility)
- Missing security headers (CSP, X-Frame-Options, X-Content-Type-Options)
"""

from __future__ import annotations

import json
from typing import Dict, Tuple


def _page_shell(title: str, body: str, active: str) -> bytes:
    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }}
    header {{ background: #1e293b; color: #fff; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }}
    nav a {{ color: #e2e8f0; margin-left: 16px; text-decoration: none; font-size: 14px; font-weight: 600; }}
    nav a.active {{ color: #38bdf8; }}
    main {{ max-width: 960px; margin: 24px auto; padding: 0 20px; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px; margin-bottom: 16px; }}
    .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }}
    .btn {{ background: #2563eb; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
    .price {{ color: #dc2626; font-weight: 700; font-size: 16px; }}
    input {{ padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 6px; margin-right: 8px; }}
  </style>
</head>
<body>
  <header>
    <div><strong>DemoShop · 内置测试练习商城</strong></div>
    <nav>
      <a href="/demo-target/" class="{'active' if active == 'home' else ''}">商品首页</a>
      <a href="/demo-target/checkout" class="{'active' if active == 'checkout' else ''}">结算页</a>
      <a href="/demo-target/profile" class="{'active' if active == 'profile' else ''}">个人中心</a>
      <a href="/demo-target/broken-promo">限时活动(失效链接)</a>
    </nav>
  </header>
  <main>{body}</main>
</body>
</html>"""
    return html.encode("utf-8")


_TINY_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="72">'
    '<rect width="120" height="72" rx="8" fill="#e0e7ff"/>'
    '<text x="60" y="42" text-anchor="middle" font-size="13" fill="#3730a3">Demo Item</text></svg>'
).encode("utf-8")


def handle_demo_target(subpath: str) -> Tuple[int, str, bytes, Dict[str, str]]:
    """Return (status_code, content_type, body_bytes, extra_headers) for /demo-target/*."""
    clean = (subpath or "/").split("?")[0]
    if clean in ("/", ""):
        body = """
        <div class="card">
          <h1>欢迎来到 DemoShop 练习靶场</h1>
          <p>这是 AutoQAScan 内置的离线练习网站，故意埋入了死链、500 接口报错、控制台异常、缺少图片说明文字与缺少安全响应头，用于演示真实自动化巡检。</p>
          <form method="GET" action="/demo-target/">
            <input type="search" name="q" placeholder="搜索商品关键字" />
            <button type="submit" class="btn">搜索</button>
          </form>
        </div>
        <div id="products-box" class="grid"></div>
        <script>
          fetch('/demo-target/api/products')
            .then(r => r.json())
            .then(d => {
              const box = document.getElementById('products-box');
              box.innerHTML = d.items.map(it =>
                `<div class="card">
                   <img src="/demo-target/img/item.svg" width="120" height="72" />
                   <h3>${it.name}</h3>
                   <div class="price">¥${it.price}</div>
                 </div>`
              ).join('');
            });
        </script>
        """
        return 200, "text/html; charset=utf-8", _page_shell("DemoShop 首页", body, "home"), {}

    if clean == "/checkout":
        body = """
        <div class="card">
          <h1>订单结算中心</h1>
          <p id="inv-status">正在核验库存状态...</p>
          <form id="checkout-form" action="/demo-target/checkout" method="POST">
            <input type="text" name="coupon_code" placeholder="输入优惠券码" />
            <button type="submit" class="btn"></button>
          </form>
        </div>
        <script>
          fetch('/demo-target/api/inventory')
            .then(r => {
              if (!r.ok) {
                console.error('库存校验接口异常: HTTP ' + r.status);
                document.getElementById('inv-status').textContent = '库存校验失败（接口返回 ' + r.status + '）';
              }
            });
        </script>
        """
        return 200, "text/html; charset=utf-8", _page_shell("订单结算", body, "checkout"), {}

    if clean == "/profile":
        body = """
        <div class="card">
          <h1>会员个人中心</h1>
          <p>当前登录账号：demo_tester（示例数据）</p>
          <p>最近订单状态：待发货</p>
          <a href="/demo-target/" class="btn" style="display:inline-block;text-decoration:none;">返回商品首页</a>
        </div>
        """
        return (
            200,
            "text/html; charset=utf-8",
            _page_shell("个人中心", body, "profile"),
            {"X-Content-Type-Options": "nosniff"},
        )

    if clean == "/api/products":
        data = {
            "ok": True,
            "items": [
                {"id": 1, "name": "机械键盘 K8", "price": 329.0},
                {"id": 2, "name": "无线鼠标 M3", "price": 149.0},
                {"id": 3, "name": "显示器支架 S1", "price": 199.0},
            ],
        }
        return 200, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False).encode("utf-8"), {}

    if clean == "/api/inventory":
        data = {"ok": False, "error": "Database connection pool exhausted (simulated 500 error)"}
        return 500, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False).encode("utf-8"), {}

    if clean == "/img/item.svg":
        return 200, "image/svg+xml", _TINY_SVG, {}

    return 404, "text/html; charset=utf-8", b"<h1>404 Not Found</h1><p>This promo link is intentionally broken.</p>", {}
