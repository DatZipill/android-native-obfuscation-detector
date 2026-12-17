#!/usr/bin/env python3
"""
scan_orchestrator.py - Điều phối quét toàn bộ .so arm64-v8a từ 1 file .apk
hoặc 1 thư mục Android project đã build sẵn.

Hỗ trợ 2 chế độ:
  - mode="fast"   (mặc định): Dùng scanner.py (ELF64 + Capstone), trả kết quả < 2s.
  - mode="ghidra"           : Dùng ghidra_headless_runner.py (analyzeHeadless).
"""

import json
import os
import sys
import tempfile

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.abspath(os.path.join(SCRIPTS_DIR, "..", "web"))
for _d in (SCRIPTS_DIR, WEB_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

from apk_extractor import extract_so_from_apk, find_so_in_project
from ghidra_headless_runner import run_detectors_headless
import scanner


def _run_single_so(so_path: str, mode: str, timeout: int) -> dict:
    """Chạy phân tích trên 1 file .so và chuẩn hóa cấu trúc JSON trả về."""
    if mode == "ghidra":
        raw = run_detectors_headless(so_path, timeout=timeout)
        if "error" in raw:
            return {"engine": "ghidra", "error": raw["error"]}
        det = raw.get("detectors", {})
        return {
            "engine": "ghidra",
            "string_encryption": {
                "status": det.get("string_encryption", {}).get("status", "CLEAN"),
                "detected": det.get("string_encryption", {}).get("detected", False),
                "count": len(det.get("string_encryption", {}).get("functions", [])),
            },
            "mba": {
                "status": det.get("mba", {}).get("status", "CLEAN"),
                "detected": det.get("mba", {}).get("detected", False),
                "count": len(det.get("mba", {}).get("functions", [])),
            },
            "cff": {
                "status": det.get("cff", {}).get("status", "CLEAN"),
                "detected": det.get("cff", {}).get("detected", False),
                "count": len(det.get("cff", {}).get("functions", [])),
            },
            "raw": raw,
        }

    # Fast Mode (Capstone + ELF64 parser)
    try:
        with open(so_path, "rb") as f:
            raw_bytes = f.read()
        if not raw_bytes:
            return {"engine": "fast", "error": "File .so bị rỗng."}
        res = scanner.scan_elf_bytes(raw_bytes, os.path.basename(so_path))
        return {
            "engine": "fast",
            "function_count": res["meta"]["function_count"],
            "scan_time_ms": res["meta"]["scan_time_ms"],
            "string_encryption": {
                "status": res["string"]["status"],
                "detected": res["string"]["detected"],
                "count": len(res["string"]["functions"]),
                "max_entropy_64b": res["string"]["max_entropy_64b"],
            },
            "mba": {
                "status": res["mba"]["status"],
                "detected": res["mba"]["detected"],
                "count": len(res["mba"]["functions"]),
            },
            "cff": {
                "status": res["cff"]["status"],
                "detected": res["cff"]["detected"],
                "count": len(res["cff"]["functions"]),
            },
            "raw": res,
        }
    except Exception as exc:
        return {"engine": "fast", "error": str(exc)}


def scan(
    input_path: str,
    mode: str = "fast",
    use_whitelist: bool = True,
    abi: str = "arm64-v8a",
    timeout: int = 300,
) -> dict:
    """Entry point chính: nhận APK hoặc thư mục project, trả về báo cáo tổng hợp theo file."""
    if mode not in ("fast", "ghidra"):
        return {"error": f"Chế độ phân tích không hợp lệ: {mode}"}

    with tempfile.TemporaryDirectory() as tmp:
        if input_path.lower().endswith(".apk") and os.path.isfile(input_path):
            input_type = "apk"
            try:
                ext_res = extract_so_from_apk(input_path, tmp, abi=abi, use_whitelist=use_whitelist)
            except Exception as exc:
                return {"error": f"Không thể đọc file APK: {exc}"}
            if not ext_res["has_abi_dir"]:
                return {"error": f"APK không có native code ARM64 (lib/{abi}/)."}
        elif os.path.isdir(input_path):
            input_type = "project"
            try:
                ext_res = find_so_in_project(input_path, abi=abi, use_whitelist=use_whitelist)
            except Exception as exc:
                return {"error": f"Lỗi khi quét thư mục project: {exc}"}
            if not ext_res["has_abi_dir"]:
                return {
                    "error": (
                        f"Không tìm thấy .so {abi} nào trong thư mục project. "
                        "Hãy kiểm tra đường dẫn hoặc chạy ./gradlew assembleDebug trước."
                    )
                }
        else:
            return {"error": "Input phải là file .apk tồn tại hoặc thư mục project Android."}

        so_files = ext_res["so_files"]
        skipped = ext_res["skipped"]

        results = {}
        for so in so_files:
            results[os.path.basename(so)] = _run_single_so(so, mode=mode, timeout=timeout)

        note = None
        if not results and skipped:
            note = f"Tất cả {len(skipped)} file .so tìm thấy đều nằm trong whitelist thư viện bên thứ 3."

        return {
            "input": os.path.basename(os.path.abspath(input_path)),
            "input_type": input_type,
            "engine": mode,
            "abi": abi,
            "total_scanned": len(results),
            "skipped": skipped,
            "note": note,
            "results": results,
        }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cách dùng: python3 scan_orchestrator.py <file.apk | thu_muc_project> [fast|ghidra]")
        sys.exit(1)
    arg_path = sys.argv[1]
    arg_mode = sys.argv[2] if len(sys.argv) > 2 else "fast"
    out = scan(arg_path, mode=arg_mode)
    # Tóm tắt ngắn gọn ra console (bỏ raw nặng khi in CLI)
    compact = dict(out)
    if "results" in compact:
        compact["results"] = {
            k: {ik: iv for ik, iv in v.items() if ik != "raw"}
            for k, v in compact["results"].items()
        }
    print(json.dumps(compact, indent=2, ensure_ascii=False))
