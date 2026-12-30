from __future__ import annotations

import io
import zipfile

import pytest

from core.apk_analyzer import analyze_apk_bytes, build_demo_apk_bytes, parse_axml
from core.generators import generate_playwright_script, generate_test_cases


def test_binary_axml_demo_apk_full_audit() -> None:
    apk_bytes = build_demo_apk_bytes()
    report = analyze_apk_bytes(apk_bytes, filename="demo_shop_v2.1.apk", gate_threshold=90.0)

    assert report["target_type"] == "apk"
    assert report["gate_status"] == "FAIL"
    meta = report["apk_meta"]
    assert meta["package"] == "com.demo.shopapp"
    assert meta["version_name"] == "2.1.0"
    assert meta["version_code"] == 21
    assert meta["min_sdk"] == 24
    assert meta["target_sdk"] == 34
    assert meta["debuggable"] is True
    assert meta["allow_backup"] is True
    assert meta["uses_cleartext"] is True

    codes = {d["code"] for d in report["defects"]}
    assert "DEBUGGABLE_TRUE" in codes
    assert "ALLOW_BACKUP_TRUE" in codes
    assert "CLEARTEXT_TRAFFIC_TRUE" in codes
    assert "MANY_DANGEROUS_PERMS" in codes
    assert "UNPROTECTED_EXPORTED_COMPONENT" in codes
    assert "HARDCODED_HTTP_URLS" in codes
    assert "HARDCODED_PRIVATE_IP" in codes

    assert report["summary"]["dangerous_permissions"] == 4
    assert report["summary"]["exposed_components"] == 2  # MainActivity is launcher so excluded

    cases = generate_test_cases(report)
    assert len(cases) >= 7
    script = generate_playwright_script(report)
    assert "test_apk_release_quality_gate" in script


def test_reject_invalid_apk_inputs() -> None:
    with pytest.raises(ValueError):
        analyze_apk_bytes(b"not a zip file", "bad.apk")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hello.txt", b"no manifest here")
    with pytest.raises(ValueError):
        analyze_apk_bytes(buf.getvalue(), "no_manifest.apk")


def test_plain_xml_manifest_fallback() -> None:
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.safe.app" android:versionName="1.0.0">
      <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
      <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="true">
          <intent-filter>
            <action android:name="android.intent.action.MAIN" />
          </intent-filter>
        </activity>
      </application>
    </manifest>"""
    parsed = parse_axml(xml_bytes)
    assert parsed["package"] == "com.safe.app"
    assert parsed["debuggable"] is False
    assert parsed["allow_backup"] is False
    assert parsed["components"][0]["is_launcher"] is True
