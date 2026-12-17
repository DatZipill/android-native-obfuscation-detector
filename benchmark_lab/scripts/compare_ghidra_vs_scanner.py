#!/usr/bin/env python3
"""
compare_ghidra_vs_scanner.py - Đối chiếu trực tiếp output của PyGhidra Headless
(run_all_detectors.py) với lõi Python/Capstone (scanner.py) trên cùng bộ file .so.
"""

import argparse
import glob
import json
import os
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.abspath(os.path.join(SCRIPTS_DIR, "..", "web"))
for _d in (SCRIPTS_DIR, WEB_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

from ghidra_headless_runner import run_detectors_headless
import scanner


def _extract_func_names(items: list) -> set:
    names = set()
    for it in items:
        if isinstance(it, dict):
            names.add(it.get("function", ""))
        else:
            names.add(str(it))
    return {n for n in names if n}


def compare_file(so_path: str, timeout: int = 300) -> dict:
    """Chạy cả scanner.py và Ghidra Headless trên cùng 1 file .so rồi đối chiếu."""
    name = os.path.basename(so_path)
    with open(so_path, "rb") as f:
        fast = scanner.scan_elf_bytes(f.read(), name)

    ghidra = run_detectors_headless(so_path, timeout=timeout)
    if "error" in ghidra:
        return {"file": name, "error": ghidra["error"]}

    det_g = ghidra["detectors"]
    pairs = (
        ("string", fast["string"], det_g["string_encryption"]),
        ("mba", fast["mba"], det_g["mba"]),
        ("cff", fast["cff"], det_g["cff"]),
    )

    diffs = []
    summary = {}
    for key, f_res, g_res in pairs:
        f_det = bool(f_res["detected"])
        g_det = bool(g_res["detected"])
        f_st = f_res["status"]
        g_st = g_res["status"]
        f_fns = _extract_func_names(f_res.get("functions", []))
        g_fns = _extract_func_names(g_res.get("functions", []))
        only_fast = sorted(f_fns - g_fns)
        only_ghidra = sorted(g_fns - f_fns)

        status_match = f_st == g_st
        det_match = f_det == g_det
        funcs_match = f_fns == g_fns
        if not (status_match and funcs_match):
            diffs.append({
                "detector": key,
                "fast_status": f_st,
                "ghidra_status": g_st,
                "only_fast": only_fast,
                "only_ghidra": only_ghidra,
            })

        summary[key] = {
            "fast_status": f_st,
            "ghidra_status": g_st,
            "detected_match": det_match,
            "status_match": status_match,
            "funcs_match": funcs_match,
            "fast_funcs": sorted(f_fns),
            "ghidra_funcs": sorted(g_fns),
        }

    return {
        "file": name,
        "fast_ms": fast["meta"]["scan_time_ms"],
        "ghidra_ms": ghidra.get("headless_time_ms"),
        "entropy_fast": fast["string"]["max_entropy_64b"],
        "entropy_ghidra": det_g["string_encryption"]["max_entropy_64b"],
        "summary": summary,
        "diffs": diffs,
    }


def main():
    parser = argparse.ArgumentParser(description="Đối chiếu PyGhidra Headless vs scanner.py")
    parser.add_argument("targets", nargs="*", help="File .so hoặc thư mục chứa .so")
    parser.add_argument("--json-out", help="Lưu báo cáo chi tiết ra file JSON")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()

    base = os.path.abspath(os.path.join(SCRIPTS_DIR, ".."))
    so_paths = []
    if args.targets:
        for t in args.targets:
            if os.path.isdir(t):
                so_paths.extend(sorted(glob.glob(os.path.join(t, "*.so"))))
            elif os.path.isfile(t):
                so_paths.append(t)
    else:
        for sub in ("output", "output_heldout"):
            so_paths.extend(sorted(glob.glob(os.path.join(base, sub, "*.so"))))

    if not so_paths:
        print("[!] Không tìm thấy file .so nào để đối chiếu.")
        sys.exit(1)

    print("=" * 88)
    print(f"[*] ĐỐI CHIẾU GHIDRA HEADLESS vs SCANNER.PY ({len(so_paths)} file .so)")
    print("=" * 88)
    print(f"{'File .so':<28} | {'Fast(ms)':>8} | {'Ghidra(ms)':>10} | {'Det Match':>9} | {'Func Diff'}")
    print("-" * 88)

    results = []
    det_total = 0
    det_agree = 0
    func_total = 0
    func_agree = 0

    for path in so_paths:
        row = compare_file(path, timeout=args.timeout)
        results.append(row)
        if "error" in row:
            print(f"{row['file']:<28} | ERROR: {row['error']}")
            continue

        s = row["summary"]
        d_ok = sum(1 for k in ("string", "mba", "cff") if s[k]["detected_match"])
        f_ok = sum(1 for k in ("string", "mba", "cff") if s[k]["funcs_match"])
        det_total += 3
        det_agree += d_ok
        func_total += 3
        func_agree += f_ok
        diff_desc = "EXACT" if not row["diffs"] else "; ".join(
            f"{d['detector']}(F={d['fast_status']}/G={d['ghidra_status']},+F={d['only_fast']},+G={d['only_ghidra']})"
            for d in row["diffs"]
        )
        print(
            f"{row['file']:<28} | {row['fast_ms']:>8.1f} | {str(row['ghidra_ms']):>10} | "
            f"{d_ok}/3       | {diff_desc}"
        )

    print("-" * 88)
    print(f"[*] Khớp phán quyết file (detected): {det_agree}/{det_total}")
    print(f"[*] Khớp chính xác tập hàm flagged  : {func_agree}/{func_total}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump({"results": results, "det_agree": det_agree, "det_total": det_total}, f, indent=2, ensure_ascii=False)
        print(f"[*] Đã ghi JSON: {args.json_out}")


if __name__ == "__main__":
    main()
