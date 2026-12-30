"""Pure-Python Android APK binary static security & QA analyzer (no adb required).

Includes a pure-Python Android Binary XML (AXML) parser supporting UTF-8 and
UTF-16LE string pools, resource ID maps, and element/attribute extraction, plus
a synthetic binary-AXML demo APK builder for offline testing & live demos.
"""

from __future__ import annotations

import hashlib
import io
import re
import struct
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Set, Tuple

# AXML chunk types
RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

DANGEROUS_PERMISSIONS = {
    "android.permission.CAMERA": "摄像头拍照/录像",
    "android.permission.RECORD_AUDIO": "麦克风录音",
    "android.permission.ACCESS_FINE_LOCATION": "精确 GPS 定位",
    "android.permission.ACCESS_COARSE_LOCATION": "粗略位置信息",
    "android.permission.READ_CONTACTS": "读取通讯录",
    "android.permission.WRITE_CONTACTS": "修改通讯录",
    "android.permission.READ_SMS": "读取短信内容",
    "android.permission.SEND_SMS": "发送短信",
    "android.permission.READ_CALL_LOG": "读取通话记录",
    "android.permission.READ_PHONE_STATE": "读取设备 IMEI/电话状态",
    "android.permission.READ_EXTERNAL_STORAGE": "读取外部存储文件",
    "android.permission.WRITE_EXTERNAL_STORAGE": "写入外部存储文件",
    "android.permission.SYSTEM_ALERT_WINDOW": "悬浮窗覆盖其他应用",
    "android.permission.REQUEST_INSTALL_PACKAGES": "请求安装其他 APK",
}

APK_DIM_LABELS = {
    "manifest_config": "打包与安全开关",
    "permissions": "敏感权限最小化",
    "components": "组件暴露防越权",
    "secrets_network": "硬编码与明文接口",
    "signature": "安装包签名完整性",
    "size_hygiene": "包体结构与体积",
}

SEVERITY_DEDUCTIONS = {"S1": 24, "S2": 13, "S3": 6, "S4": 2}


def _fp(dimension: str, code: str, location: str) -> str:
    return hashlib.sha1(f"{dimension}|{code}|{location}".encode("utf-8")).hexdigest()[:12]


def _decode_length8(data: bytes, offset: int) -> Tuple[int, int]:
    val = data[offset]
    offset += 1
    if val & 0x80:
        val = ((val & 0x7F) << 8) | data[offset]
        offset += 1
    return val, offset


def _decode_length16(data: bytes, offset: int) -> Tuple[int, int]:
    val = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if val & 0x8000:
        lo = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        val = ((val & 0x7FFF) << 16) | lo
    return val, offset


def parse_axml(data: bytes) -> Dict[str, Any]:
    """Parse Android binary XML (AndroidManifest.xml) into structured metadata."""
    if len(data) < 8:
        raise ValueError("AndroidManifest.xml 数据长度不足。")

    # Fallback if plain UTF-8 XML is encountered
    if data.lstrip().startswith(b"<"):
        return _parse_plain_xml_manifest(data.decode("utf-8", errors="replace"))

    chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != RES_XML_TYPE:
        raise ValueError(f"不是有效的二进制 AXML 文件 (chunk_type=0x{chunk_type:04x})。")

    strings: List[str] = []
    pos = header_size
    limit = min(len(data), total_size)

    manifest_attrs: Dict[str, Any] = {}
    uses_sdk: Dict[str, Any] = {}
    app_attrs: Dict[str, Any] = {}
    permissions: List[str] = []
    components: List[Dict[str, Any]] = []
    cur_comp: Dict[str, Any] | None = None
    in_intent_filter = False

    def get_str(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        return ""

    while pos + 8 <= limit:
        c_type, c_hdr, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > len(data):
            break

        if c_type == RES_STRING_POOL_TYPE:
            str_count, _style_count, flags, str_start, _styles_start = struct.unpack_from("<IIIII", data, pos + 8)
            is_utf8 = bool(flags & (1 << 8))
            offsets = [struct.unpack_from("<I", data, pos + c_hdr + i * 4)[0] for i in range(str_count)]
            pool_base = pos + str_start
            strings = []
            for off in offsets:
                s_pos = pool_base + off
                if s_pos >= pos + c_size:
                    strings.append("")
                    continue
                if is_utf8:
                    _char_len, s_pos = _decode_length8(data, s_pos)
                    byte_len, s_pos = _decode_length8(data, s_pos)
                    strings.append(data[s_pos : s_pos + byte_len].decode("utf-8", errors="replace"))
                else:
                    char_len, s_pos = _decode_length16(data, s_pos)
                    strings.append(data[s_pos : s_pos + char_len * 2].decode("utf-16le", errors="replace"))

        elif c_type == RES_XML_START_ELEMENT_TYPE and c_size >= 36:
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, pos + 16)
            tag_name = get_str(name_idx)
            attrs: Dict[str, Any] = {}
            base_attr = pos + 16 + attr_start
            for i in range(attr_count):
                a_off = base_attr + i * attr_size
                if a_off + 20 > pos + c_size:
                    break
                _a_ns, a_name_idx, a_raw_idx, _tv_size, _tv_res0, tv_type, tv_data = struct.unpack_from("<IIIHBBI", data, a_off)
                a_name = get_str(a_name_idx)
                if tv_type == TYPE_STRING:
                    val: Any = get_str(tv_data if tv_data != 0xFFFFFFFF else a_raw_idx)
                elif tv_type == TYPE_INT_BOOLEAN:
                    val = tv_data != 0
                elif tv_type in (TYPE_INT_DEC, TYPE_INT_HEX):
                    val = tv_data
                else:
                    val = get_str(a_raw_idx) if a_raw_idx != 0xFFFFFFFF else tv_data
                attrs[a_name] = val

            if tag_name == "manifest":
                manifest_attrs.update(attrs)
            elif tag_name == "uses-sdk":
                uses_sdk.update(attrs)
            elif tag_name == "uses-permission":
                pname = str(attrs.get("name") or "")
                if pname:
                    permissions.append(pname)
            elif tag_name == "application":
                app_attrs.update(attrs)
            elif tag_name in ("activity", "activity-alias", "service", "receiver", "provider"):
                cur_comp = {
                    "kind": tag_name,
                    "name": str(attrs.get("name") or ""),
                    "exported": attrs.get("exported"),
                    "permission": str(attrs.get("permission") or ""),
                    "has_intent_filter": False,
                    "is_launcher": False,
                }
            elif tag_name == "intent-filter" and cur_comp is not None:
                in_intent_filter = True
                cur_comp["has_intent_filter"] = True
            elif tag_name in ("action", "category") and in_intent_filter and cur_comp is not None:
                nm = str(attrs.get("name") or "")
                if nm in ("android.intent.action.MAIN", "android.intent.category.LAUNCHER"):
                    cur_comp["is_launcher"] = True

        elif c_type == RES_XML_END_ELEMENT_TYPE and c_size >= 24:
            _ns_idx, name_idx = struct.unpack_from("<II", data, pos + 16)
            tag_name = get_str(name_idx)
            if tag_name == "intent-filter":
                in_intent_filter = False
            elif tag_name in ("activity", "activity-alias", "service", "receiver", "provider") and cur_comp is not None:
                components.append(cur_comp)
                cur_comp = None

        pos += c_size

    return {
        "package": str(manifest_attrs.get("package") or ""),
        "version_name": str(manifest_attrs.get("versionName") or ""),
        "version_code": manifest_attrs.get("versionCode"),
        "min_sdk": uses_sdk.get("minSdkVersion"),
        "target_sdk": uses_sdk.get("targetSdkVersion"),
        "debuggable": bool(app_attrs.get("debuggable", False)),
        "allow_backup": bool(app_attrs.get("allowBackup", True)),
        "uses_cleartext": bool(app_attrs.get("usesCleartextTraffic", False)),
        "permissions": list(dict.fromkeys(permissions)),
        "components": components,
    }


def _parse_plain_xml_manifest(xml_text: str) -> Dict[str, Any]:
    root = ET.fromstring(xml_text)
    ns = "{http://schemas.android.com/apk/res/android}"

    def ga(el: ET.Element, name: str, default: Any = None) -> Any:
        return el.attrib.get(f"{ns}{name}", el.attrib.get(name, default))

    def to_bool(v: Any, default: bool = False) -> bool:
        if v is None:
            return default
        return str(v).lower() == "true"

    uses_sdk_el = root.find("uses-sdk")
    app_el = root.find("application")
    permissions = [ga(el, "name", "") for el in root.findall("uses-permission") if ga(el, "name", "")]
    components: List[Dict[str, Any]] = []
    if app_el is not None:
        for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
            for el in app_el.findall(kind):
                filters = el.findall("intent-filter")
                is_launcher = any(
                    ga(ch, "name") in ("android.intent.action.MAIN", "android.intent.category.LAUNCHER")
                    for flt in filters
                    for ch in list(flt)
                )
                exp_raw = ga(el, "exported", None)
                components.append(
                    {
                        "kind": kind,
                        "name": str(ga(el, "name", "")),
                        "exported": None if exp_raw is None else to_bool(exp_raw),
                        "permission": str(ga(el, "permission", "") or ""),
                        "has_intent_filter": bool(filters),
                        "is_launcher": is_launcher,
                    }
                )
    return {
        "package": str(root.attrib.get("package", "")),
        "version_name": str(ga(root, "versionName", "")),
        "version_code": ga(root, "versionCode", None),
        "min_sdk": ga(uses_sdk_el, "minSdkVersion", None) if uses_sdk_el is not None else None,
        "target_sdk": ga(uses_sdk_el, "targetSdkVersion", None) if uses_sdk_el is not None else None,
        "debuggable": to_bool(ga(app_el, "debuggable"), False) if app_el is not None else False,
        "allow_backup": to_bool(ga(app_el, "allowBackup"), True) if app_el is not None else True,
        "uses_cleartext": to_bool(ga(app_el, "usesCleartextTraffic"), False) if app_el is not None else False,
        "permissions": list(dict.fromkeys(permissions)),
        "components": components,
    }


def _scan_dex_strings(zf: zipfile.ZipFile) -> Dict[str, List[str]]:
    http_urls: Set[str] = set()
    private_ips: Set[str] = set()
    secret_hits: Set[str] = set()

    url_re = re.compile(rb"http://[a-zA-Z0-9._-]+(?::\d+)?(?:/[a-zA-Z0-9._/?=&%-]*)?")
    ip_re = re.compile(rb"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
    secret_re = re.compile(rb"(?:sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})")

    skip_domains = (b"schemas.android.com", b"www.w3.org", b"ns.adobe.com", b"xml.org", b"apache.org")
    for info in zf.infolist():
        low = info.filename.lower()
        if not (low.endswith(".dex") or (low.startswith("assets/") and info.file_size < 512_000)):
            continue
        if info.file_size > 15 * 1024 * 1024:
            continue
        blob = zf.read(info.filename)
        for m in url_re.findall(blob):
            if any(sd in m for sd in skip_domains):
                continue
            http_urls.add(m.decode("ascii", errors="ignore"))
            if len(http_urls) >= 30:
                break
        for m in ip_re.findall(blob):
            private_ips.add(m.decode("ascii", errors="ignore"))
            if len(private_ips) >= 20:
                break
        for m in secret_re.findall(blob):
            val = m.decode("ascii", errors="ignore")
            secret_hits.add(val[:8] + "****" + val[-4:])

    return {
        "http_urls": sorted(http_urls)[:15],
        "private_ips": sorted(private_ips)[:15],
        "secret_hits": sorted(secret_hits)[:10],
    }


def analyze_apk_bytes(raw_bytes: bytes, filename: str = "app.apk", gate_threshold: float = 90.0) -> Dict[str, Any]:
    """Run static security & QA audit against an APK binary ZIP archive."""
    t0 = time.perf_counter()
    if len(raw_bytes) < 22 or raw_bytes[:2] != b"PK":
        raise ValueError("上传的文件不是有效的 APK 安装包（APK 本质是 ZIP 归档，缺少 PK 文件头）。")

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"APK 文件已损坏，无法解压: {exc}") from exc

    with zf:
        names = zf.namelist()
        if "AndroidManifest.xml" not in names:
            raise ValueError("ZIP 中缺少 AndroidManifest.xml，请确认上传的是标准 Android APK 文件。")

        manifest_data = zf.read("AndroidManifest.xml")
        manifest = parse_axml(manifest_data)

        # Size breakdown
        size_cats = {"dex": 0, "native_so": 0, "resources": 0, "assets": 0, "other": 0}
        sig_files: List[str] = []
        dex_count = 0
        for info in zf.infolist():
            fn = info.filename
            low = fn.lower()
            if low.startswith("meta-inf/") and low.endswith((".rsa", ".dsa", ".ec", ".sf")):
                sig_files.append(fn)
            if low.endswith(".dex"):
                size_cats["dex"] += info.file_size
                dex_count += 1
            elif low.startswith("lib/") and low.endswith(".so"):
                size_cats["native_so"] += info.file_size
            elif low.startswith("res/") or low == "resources.arsc":
                size_cats["resources"] += info.file_size
            elif low.startswith("assets/"):
                size_cats["assets"] += info.file_size
            else:
                size_cats["other"] += info.file_size

        dex_scan = _scan_dex_strings(zf)

    defects: List[Dict[str, Any]] = []
    seq = 1

    def add_defect(dimension: str, code: str, severity: str, priority: str, title: str, plain: str, fix: str, loc: str, ev: str) -> None:
        nonlocal seq
        defects.append(
            {
                "id": f"APK-{seq:03d}",
                "fingerprint": _fp(dimension, code, loc),
                "dimension": dimension,
                "code": code,
                "severity": severity,
                "priority": priority,
                "title": title,
                "plain_explain": plain,
                "fix_advice": fix,
                "location": loc,
                "evidence": ev,
            }
        )
        seq += 1

    # 1. Manifest config checks
    if manifest["debuggable"]:
        add_defect(
            "manifest_config",
            "DEBUGGABLE_TRUE",
            "S1",
            "P0",
            "安装包开启了 debuggable=true 调试开关",
            "正式发给用户的包还开着调试模式，别人可以用工具挂上调试器偷看内部数据和改写逻辑。",
            "在 Gradle release buildType 中设置 debuggable = false 后重新打包。",
            "AndroidManifest.xml -> <application>",
            "android:debuggable=true",
        )
    if manifest["allow_backup"]:
        add_defect(
            "manifest_config",
            "ALLOW_BACKUP_TRUE",
            "S2",
            "P1",
            "允许通过系统备份导出应用数据 (allowBackup=true)",
            "手机连上电脑后，他人可能通过 adb backup 把应用本地缓存和隐私数据直接导出。",
            "在 <application> 中显式设置 android:allowBackup=\"false\"。",
            "AndroidManifest.xml -> <application>",
            "android:allowBackup=true",
        )
    if manifest["uses_cleartext"]:
        add_defect(
            "manifest_config",
            "CLEARTEXT_TRAFFIC_TRUE",
            "S2",
            "P1",
            "允许明文 HTTP 网络通信 (usesCleartextTraffic=true)",
            "应用在公共 Wi-Fi 下发出的数据可能没有加密，容易被抓包看到或篡改。",
            "关闭 usesCleartextTraffic，并将所有接口迁移至 HTTPS。",
            "AndroidManifest.xml -> <application>",
            "android:usesCleartextTraffic=true",
        )

    # 2. Dangerous permissions
    risky_perms = [
        {"permission": p, "label": DANGEROUS_PERMISSIONS[p]}
        for p in manifest["permissions"]
        if p in DANGEROUS_PERMISSIONS
    ]
    if len(risky_perms) >= 4:
        add_defect(
            "permissions",
            "MANY_DANGEROUS_PERMS",
            "S3",
            "P2",
            f"声明了 {len(risky_perms)} 项敏感权限，需核查最小必要原则",
            "要的权限越多，用户越不敢安装，上架应用商店也容易被拒审。",
            "逐项核对业务是否真用到，移除废弃 SDK 带来的多余权限。",
            "AndroidManifest.xml -> <uses-permission>",
            ", ".join(p["permission"] for p in risky_perms),
        )

    # 3. Exported components check
    exposed_components: List[Dict[str, Any]] = []
    for comp in manifest["components"]:
        is_exp = comp["exported"] is True or (comp["exported"] is None and comp["has_intent_filter"])
        if is_exp and not comp["is_launcher"] and not comp["permission"]:
            exposed_components.append(comp)
            add_defect(
                "components",
                "UNPROTECTED_EXPORTED_COMPONENT",
                "S2",
                "P1",
                f"组件对外暴露且未设置权限保护: {comp['kind']} ({comp['name']})",
                "手机上其他恶意 App 可以直接绕过首页或登录页，强行唤起这个内部页面或服务。",
                "无需外部唤起请设置 android:exported=\"false\"；确需暴露请增加自定义 android:permission。",
                f"AndroidManifest.xml -> {comp['name']}",
                f"kind={comp['kind']}, exported={comp['exported']}, has_intent_filter={comp['has_intent_filter']}, permission=None",
            )

    # 4. DEX hardcoded URLs / private IPs / keys
    if dex_scan["http_urls"]:
        add_defect(
            "secrets_network",
            "HARDCODED_HTTP_URLS",
            "S2",
            "P1",
            f"发现 {len(dex_scan['http_urls'])} 个硬编码明文 http:// 地址",
            "安装包里写死了不加密的网址，可能把测试接口或明文流量暴露给外网。",
            "改为 HTTPS 并通过构建配置下发域名，避免写死在代码里。",
            "classes.dex / assets",
            ", ".join(dex_scan["http_urls"][:5]),
        )
    if dex_scan["private_ips"]:
        add_defect(
            "secrets_network",
            "HARDCODED_PRIVATE_IP",
            "S3",
            "P2",
            f"发现疑似内网测试 IP 残留: {', '.join(dex_scan['private_ips'][:5])}",
            "安装包里还留着公司内网 IP，可能忘记切回正式环境地址，用户端会直接连不上。",
            "打包前核对环境切换开关，清理测试环境 IP 地址。",
            "classes.dex / assets",
            ", ".join(dex_scan["private_ips"][:5]),
        )
    if dex_scan["secret_hits"]:
        add_defect(
            "secrets_network",
            "HARDCODED_SECRET_KEY",
            "S1",
            "P0",
            "发现疑似硬编码密钥/API Key 特征字符串",
            "任何人解压安装包就能拿走你的密钥去盗刷接口或读取云资源，风险极高。",
            "立即吊销已泄露密钥，改为通过后端服务端代理调用接口。",
            "classes.dex / assets",
            ", ".join(dex_scan["secret_hits"]),
        )

    # 5. Signature check
    has_sig = any(s.lower().endswith((".rsa", ".dsa", ".ec")) for s in sig_files)
    if not has_sig:
        add_defect(
            "signature",
            "MISSING_V1_SIGNATURE",
            "S3",
            "P2",
            "META-INF 中未检测到 V1 签名证书文件 (.RSA/.DSA/.EC)",
            "未签名的包无法直接安装到手机上（若仅启用 V2/V3 签名请结合 apksigner 复核）。",
            "使用正式 release keystore 对安装包执行 V1+V2/V3 签名。",
            "META-INF/",
            f"signature_files={sig_files}",
        )

    # 6. Size check
    total_mb = round(len(raw_bytes) / (1024 * 1024), 2)
    if total_mb > 100:
        add_defect(
            "size_hygiene",
            "OVERSIZED_APK",
            "S4",
            "P2",
            f"安装包体积超过 100MB ({total_mb} MB)",
            "包太大导致用户下载耗时增加，转化率下降。",
            "启用资源混淆压缩、分包(AAB)并移除冗余图片与未用 SO 架构。",
            filename,
            f"size_mb={total_mb}",
        )

    dim_scores = {k: 100 for k in APK_DIM_LABELS}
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

    return {
        "run_id": f"apk_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}",
        "target_type": "apk",
        "target_label": f"{filename} ({manifest['package'] or 'unknown.pkg'})",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "gate_threshold": gate_threshold,
        "health_score": health_score,
        "gate_status": gate_status,
        "dimension_labels": APK_DIM_LABELS,
        "dimension_scores": dim_scores,
        "summary": {
            "package": manifest["package"],
            "version_name": manifest["version_name"],
            "version_code": manifest["version_code"],
            "min_sdk": manifest["min_sdk"],
            "target_sdk": manifest["target_sdk"],
            "apk_size_mb": total_mb,
            "dex_count": dex_count,
            "permissions_total": len(manifest["permissions"]),
            "dangerous_permissions": len(risky_perms),
            "components_total": len(manifest["components"]),
            "exposed_components": len(exposed_components),
            "defect_count": len(defects),
            "s1_count": s1_count,
            "s2_count": sum(1 for d in defects if d["severity"] == "S2"),
            "s3_count": sum(1 for d in defects if d["severity"] == "S3"),
            "s4_count": sum(1 for d in defects if d["severity"] == "S4"),
        },
        "coverage_note": (
            "本报告由纯 Python 二进制 APK 静态分析引擎生成（无需 adb 或真机），覆盖 Manifest 配置安全开关、"
            "敏感权限清单、四大组件暴露面、签名检查、DEX 硬编码明文地址/内网 IP/密钥特征及体积剖析。"
            "实际真机安装兼容性、闪退 ANR、前后台切换与弱网表现仍需配合真机/云真机动态回归测试。"
        ),
        "apk_meta": manifest,
        "risky_permissions": risky_perms,
        "exposed_components": exposed_components,
        "dex_scan": dex_scan,
        "size_breakdown": size_cats,
        "signature_files": sig_files,
        "defects": sorted(defects, key=lambda d: (d["severity"], d["dimension"])),
    }


def _encode_axml_demo(strings_list: List[str], events: List[Tuple]) -> bytes:
    """Encode a valid little-endian Android Binary XML (AXML) stream using UTF-16LE string pool."""
    str_index = {s: i for i, s in enumerate(strings_list)}

    # Build UTF-16LE string pool payload
    offsets: List[int] = []
    pool_buf = bytearray()
    for s in strings_list:
        offsets.append(len(pool_buf))
        enc = s.encode("utf-16le")
        pool_buf.extend(struct.pack("<H", len(s)))
        pool_buf.extend(enc)
        pool_buf.extend(b"\x00\x00")
    while len(pool_buf) % 4 != 0:
        pool_buf.append(0)

    sp_header_size = 28
    str_start = sp_header_size + len(strings_list) * 4
    sp_total_size = str_start + len(pool_buf)
    sp_chunk = bytearray()
    sp_chunk.extend(struct.pack("<HHI", RES_STRING_POOL_TYPE, sp_header_size, sp_total_size))
    sp_chunk.extend(struct.pack("<IIIII", len(strings_list), 0, 0, str_start, 0))
    for off in offsets:
        sp_chunk.extend(struct.pack("<I", off))
    sp_chunk.extend(pool_buf)

    body = bytearray()
    body.extend(sp_chunk)

    for ev in events:
        if ev[0] == "start":
            _, tag, attrs = ev
            chunk = bytearray()
            attr_bytes = bytearray()
            for aname, atype, aval in attrs:
                if atype == TYPE_STRING:
                    sidx = str_index[aval]
                    attr_bytes.extend(struct.pack("<IIIHBBI", 0xFFFFFFFF, str_index[aname], sidx, 8, 0, TYPE_STRING, sidx))
                elif atype == TYPE_INT_BOOLEAN:
                    attr_bytes.extend(struct.pack("<IIIHBBI", 0xFFFFFFFF, str_index[aname], 0xFFFFFFFF, 8, 0, TYPE_INT_BOOLEAN, 0xFFFFFFFF if aval else 0))
                else:
                    attr_bytes.extend(struct.pack("<IIIHBBI", 0xFFFFFFFF, str_index[aname], 0xFFFFFFFF, 8, 0, TYPE_INT_DEC, int(aval)))
            c_size = 36 + len(attr_bytes)
            chunk.extend(struct.pack("<HHI", RES_XML_START_ELEMENT_TYPE, 16, c_size))
            chunk.extend(struct.pack("<II", 1, 0xFFFFFFFF))
            chunk.extend(struct.pack("<IIHHH", 0xFFFFFFFF, str_index[tag], 20, 20, len(attrs)))
            chunk.extend(struct.pack("<HHH", 0, 0, 0))
            chunk.extend(attr_bytes)
            body.extend(chunk)
        elif ev[0] == "end":
            _, tag = ev
            body.extend(struct.pack("<HHIIIII", RES_XML_END_ELEMENT_TYPE, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, str_index[tag]))

    xml_hdr = struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body))
    return xml_hdr + bytes(body)


def build_demo_apk_bytes() -> bytes:
    """Create a synthetic APK with valid binary AXML manifest & sample DEX strings."""
    strings_list = [
        "manifest", "package", "com.demo.shopapp", "versionName", "2.1.0", "versionCode",
        "uses-sdk", "minSdkVersion", "targetSdkVersion",
        "uses-permission", "name",
        "android.permission.INTERNET",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_EXTERNAL_STORAGE",
        "application", "debuggable", "allowBackup", "usesCleartextTraffic",
        "activity", "com.demo.shopapp.MainActivity", "exported",
        "intent-filter", "action", "android.intent.action.MAIN",
        "com.demo.shopapp.InternalOrderActivity",
        "service", "com.demo.shopapp.SyncService",
    ]
    events = [
        ("start", "manifest", [
            ("package", TYPE_STRING, "com.demo.shopapp"),
            ("versionName", TYPE_STRING, "2.1.0"),
            ("versionCode", TYPE_INT_DEC, 21),
        ]),
        ("start", "uses-sdk", [("minSdkVersion", TYPE_INT_DEC, 24), ("targetSdkVersion", TYPE_INT_DEC, 34)]),
        ("end", "uses-sdk"),
        ("start", "uses-permission", [("name", TYPE_STRING, "android.permission.INTERNET")]),
        ("end", "uses-permission"),
        ("start", "uses-permission", [("name", TYPE_STRING, "android.permission.CAMERA")]),
        ("end", "uses-permission"),
        ("start", "uses-permission", [("name", TYPE_STRING, "android.permission.ACCESS_FINE_LOCATION")]),
        ("end", "uses-permission"),
        ("start", "uses-permission", [("name", TYPE_STRING, "android.permission.READ_CONTACTS")]),
        ("end", "uses-permission"),
        ("start", "uses-permission", [("name", TYPE_STRING, "android.permission.READ_EXTERNAL_STORAGE")]),
        ("end", "uses-permission"),
        ("start", "application", [
            ("debuggable", TYPE_INT_BOOLEAN, True),
            ("allowBackup", TYPE_INT_BOOLEAN, True),
            ("usesCleartextTraffic", TYPE_INT_BOOLEAN, True),
        ]),
        ("start", "activity", [("name", TYPE_STRING, "com.demo.shopapp.MainActivity"), ("exported", TYPE_INT_BOOLEAN, True)]),
        ("start", "intent-filter", []),
        ("start", "action", [("name", TYPE_STRING, "android.intent.action.MAIN")]),
        ("end", "action"),
        ("end", "intent-filter"),
        ("end", "activity"),
        ("start", "activity", [("name", TYPE_STRING, "com.demo.shopapp.InternalOrderActivity"), ("exported", TYPE_INT_BOOLEAN, True)]),
        ("end", "activity"),
        ("start", "service", [("name", TYPE_STRING, "com.demo.shopapp.SyncService"), ("exported", TYPE_INT_BOOLEAN, True)]),
        ("end", "service"),
        ("end", "application"),
        ("end", "manifest"),
    ]
    axml_bytes = _encode_axml_demo(strings_list, events)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", axml_bytes)
        zf.writestr(
            "classes.dex",
            b"dex\n035\x00demo_endpoint=http://192.168.1.50:8080/api/v1/orders\x00"
            b"staging=http://test-api.demo.local/login\x00",
        )
        zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nCreated-By: DemoBuilder\r\n")
        zf.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n")
        zf.writestr("META-INF/CERT.RSA", b"DEMO_CERT_PLACEHOLDER")
        zf.writestr("res/layout/activity_main.xml", b"placeholder" * 40)
    return buf.getvalue()
