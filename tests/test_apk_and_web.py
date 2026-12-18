import asyncio
import io
import json
import os
import zipfile

from aiohttp.test_utils import TestClient, TestServer

import apk_extractor
import app as web_app
import ghidra_headless_runner
import scan_orchestrator


def test_apk_extractor_filters_abi_and_whitelist(tmp_path):
    """Kiểm tra trích xuất đúng arm64-v8a và loại bỏ thư viện bên thứ 3."""
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libcustom_native.so", b"\x7fELFdummy")
        zf.writestr("lib/arm64-v8a/libc++_shared.so", b"\x7fELFcpp")
        zf.writestr("lib/arm64-v8a/libconscrypt_jni.so", b"\x7fELFconscrypt")
        zf.writestr("lib/armeabi-v7a/libcustom_native.so", b"\x7fELFarm32")

    out_dir = tmp_path / "extracted"
    res = apk_extractor.extract_so_from_apk(str(apk), str(out_dir), use_whitelist=True)
    assert res["has_abi_dir"] is True
    assert [os.path.basename(p) for p in res["so_files"]] == ["libcustom_native.so"]
    assert res["skipped"] == ["libc++_shared.so", "libconscrypt_jni.so"]


def test_scan_orchestrator_handles_apk_without_arm64(tmp_path):
    """APK không có thư mục lib/arm64-v8a/ phải trả thông báo lỗi rõ ràng."""
    apk = tmp_path / "no_arm64.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/armeabi-v7a/libfoo.so", b"\x7fELF")
    res = scan_orchestrator.scan(str(apk))
    assert "error" in res
    assert "arm64-v8a" in res["error"]


def test_ghidra_runner_handles_missing_or_empty_file(tmp_path):
    """ghidra_headless_runner trả lỗi có kiểm soát thay vì crash khi file rỗng/không tồn tại."""
    empty_so = tmp_path / "empty.so"
    empty_so.write_bytes(b"")
    r1 = ghidra_headless_runner.run_detectors_headless(str(empty_so))
    r2 = ghidra_headless_runner.run_detectors_headless(str(tmp_path / "missing.so"))
    assert "error" in r1
    assert "error" in r2


def test_web_app_scan_preset_endpoint():
    """End-to-end test HTTP routes /, /api/benchmarks, /api/scan, /api/scan-apk trên aiohttp."""
    async def _run():
        app = web_app.create_app()
        async with TestClient(TestServer(app)) as client:
            r_idx = await client.get("/")
            assert r_idx.status == 200

            r_bm = await client.get("/api/benchmarks")
            assert r_bm.status == 200
            data_bm = await r_bm.json()
            assert any(f["name"] == "libbench_string_obf.so" for f in data_bm["files"])

            r_scan = await client.post("/api/scan", json={"preset": "libbench_string_obf.so"})
            assert r_scan.status == 200
            data_scan = await r_scan.json()
            assert data_scan["string"]["status"] == "CONFIRMED"
            assert data_scan["string"]["xref_signal"] is True

            r_proxied = await client.post(
                "/scan-apk",
                json={"project_dir": "/tmp"},
                headers={"CF-Connecting-IP": "1.2.3.4"},
            )
            assert r_proxied.status == 403

    asyncio.run(_run())
