#!/usr/bin/env python3
"""
eval_v2_and_matrix.py - Đánh giá V2 (ngưỡng khóa, ca khó mô phỏng các lỗi đã biết)
& Ma trận cấu hình build (-O0 / -O1 / -O2 / -O3 và ArithmeticOpt 1 / 2 / 3),
KHÔNG hiệu chỉnh lại ngưỡng sau khi đo. Kèm khoảng tin cậy Wilson 95%.
"""

import argparse
import json
import math
import os
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.abspath(os.path.join(SCRIPTS_DIR, "..", "web"))
for _d in (SCRIPTS_DIR, WEB_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import scanner

V2_DIR = os.path.abspath(os.path.join(SCRIPTS_DIR, "..", "output_v2_blind"))
MX_DIR = os.path.abspath(os.path.join(SCRIPTS_DIR, "..", "output_matrix"))

V2_FILE_TRUTH = [
    ("libv2_clean_real.so", False, False, False),
    ("libv2_string_clean.so", False, False, False),
    ("libv2_string_obf.so", True, False, False),
    ("libv2_mba_clean.so", False, False, False),
    ("libv2_mba_obf.so", False, True, False),
    ("libv2_cff_clean.so", False, False, False),
    ("libv2_cff_obf.so", False, False, True),
    ("libv2_all_obf.so", True, True, True),
]

V2_STRING_POS = {"v2_build_ua_header", "v2_map_http_reason", "v2_check_pkg_whitelist", "v2_get_db_pragma"}
V2_MBA_POS = {"v2_mix_bbox", "v2_feistel_round", "v2_clamp_lerp", "v2_poly_digest"}
V2_CFF_POS = {"v2_semver_cmp", "v2_tlv_pack", "v2_grid_neighbor_count", "v2_tiny_clamp"}

MATRIX_CASES = [
    ("libmx_clean_O0.so", "-O0 Clean", False, False, False),
    ("libmx_str_obf_O0.so", "-O0 String", True, False, False),
    ("libmx_mba_obf_O0.so", "-O0 MBA(3)", False, True, False),
    ("libmx_cff_obf_O0.so", "-O0 CFF", False, False, True),
    ("libmx_clean_O1.so", "-O1 Clean", False, False, False),
    ("libmx_str_obf_O1.so", "-O1 String", True, False, False),
    ("libmx_mba_obf_O1.so", "-O1 MBA(3)", False, True, False),
    ("libmx_cff_obf_O1.so", "-O1 CFF", False, False, True),
    ("libmx_clean_O3.so", "-O3 Clean", False, False, False),
    ("libmx_str_obf_O3.so", "-O3 String", True, False, False),
    ("libmx_mba_obf_O3.so", "-O3 MBA(3)", False, True, False),
    ("libmx_cff_obf_O3.so", "-O3 CFF", False, False, True),
    ("libmx_mba_opt1_O2.so", "-O2 MBA(1)", False, True, False),
    ("libmx_mba_opt2_O2.so", "-O2 MBA(2)", False, True, False),
]


def wilson_ci_95(k: int, n: int) -> tuple[float, float]:
    """Khoảng tin cậy Wilson 95% (% [lo, hi]) cho cỡ mẫu nhỏ."""
    if n <= 0:
        return 0.0, 0.0
    z = 1.959964
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p)) / n + (z * z) / (4.0 * n * n))) / denom
    return round(max(0.0, center - half) * 100.0, 1), round(min(1.0, center + half) * 100.0, 1)


def calc_prf(tp: int, fp: int, fn: int) -> tuple:
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return round(prec * 100, 1), round(rec * 100, 1), round(f1 * 100, 1)


def run_evaluation(json_out: str | None = None) -> dict:
    print("=" * 84)
    print("[*] [1/2] ĐÁNH GIÁ V2 (NGƯỠNG KHÓA, CA KHÓ MÔ PHỎNG LỖI ĐÃ BIẾT — 8 files, 17 hàm)")
    print("=" * 84)
    print(f"{'File Blind V2':<26} | {'STR':<14} | {'MBA':<14} | {'CFF':<14} | Đánh giá")
    print("-" * 84)

    stats = {
        "str": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        "mba": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        "cff": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
    }
    scans = {}
    for fname, es, em, ec in V2_FILE_TRUTH:
        with open(os.path.join(V2_DIR, fname), "rb") as f:
            res = scanner.scan_elf_bytes(f.read(), fname)
        scans[fname] = res
        ps, pm, pc = res["string"]["detected"], res["mba"]["detected"], res["cff"]["detected"]
        for k, pred, exp in (("str", ps, es), ("mba", pm, em), ("cff", pc, ec)):
            stats[k]["tp" if (pred and exp) else "fp" if pred else "fn" if exp else "tn"] += 1
        ok = (ps == es) and (pm == em) and (pc == ec)
        s_lbl = f"{res['string']['status']}({len(res['string']['functions'])})"
        m_lbl = f"{res['mba']['status']}({len(res['mba']['functions'])})"
        c_lbl = f"{res['cff']['status']}({len(res['cff']['functions'])})"
        print(f"{fname:<26} | {s_lbl:<14} | {m_lbl:<14} | {c_lbl:<14} | {'OK' if ok else 'SAI'}")

    print("-" * 84)
    total_ok = sum(v["tp"] + v["tn"] for v in stats.values())
    t_lo, t_hi = wilson_ci_95(total_ok, 24)
    print(f"[*] Độ chính xác mức file V2 (24 lượt): {total_ok}/24 ({total_ok/24*100:.1f}%, Wilson 95% CI: [{t_lo}%, {t_hi}%])")
    file_metrics = {}
    for k, label in (("str", "String Encryption"), ("mba", "MBA"), ("cff", "CFF")):
        v = stats[k]
        p, r, f1 = calc_prf(v["tp"], v["fp"], v["fn"])
        acc = round((v["tp"] + v["tn"]) / 8 * 100, 1)
        alo, ahi = wilson_ci_95(v["tp"] + v["tn"], 8)
        file_metrics[k] = {"acc": acc, "ci95": [alo, ahi], **v, "p": p, "r": r, "f1": f1}
        print(f"    - {label:<18}: Acc={acc:5.1f}% [{alo}-{ahi}%] | TP={v['tp']} FP={v['fp']} TN={v['tn']} FN={v['fn']} | P={p:.1f}% R={r:.1f}% F1={f1:.1f}%")

    # Function-level on single-pass + clean_real (17 functions across 7 non-combined files)
    str_obf = {x["function"] for x in scans["libv2_string_obf.so"]["string"]["functions"]}
    str_cln = {x["function"] for x in scans["libv2_string_clean.so"]["string"]["functions"]} | {
        x["function"] for x in scans["libv2_clean_real.so"]["string"]["functions"]
    }
    sp, sr, sf1 = calc_prf(len(V2_STRING_POS & str_obf), len(str_obf - V2_STRING_POS) + len(str_cln), len(V2_STRING_POS - str_obf))
    sr_ci = wilson_ci_95(len(V2_STRING_POS & str_obf), len(V2_STRING_POS))

    mba_obf = {x["function"] for x in scans["libv2_mba_obf.so"]["mba"]["functions"]}
    mba_cln = {x["function"] for x in scans["libv2_mba_clean.so"]["mba"]["functions"]} | {
        x["function"] for x in scans["libv2_clean_real.so"]["mba"]["functions"]
    }
    mp, mr, mf1 = calc_prf(len(V2_MBA_POS & mba_obf), len(mba_cln) + len(mba_obf - V2_MBA_POS), len(V2_MBA_POS - mba_obf))
    mr_ci = wilson_ci_95(len(V2_MBA_POS & mba_obf), len(V2_MBA_POS))

    cff_obf = {x["function"] for x in scans["libv2_cff_obf.so"]["cff"]["functions"]}
    cff_cln = {x["function"] for x in scans["libv2_cff_clean.so"]["cff"]["functions"]} | {
        x["function"] for x in scans["libv2_clean_real.so"]["cff"]["functions"]
    }
    cp, cr, cf1 = calc_prf(len(V2_CFF_POS & cff_obf), len(cff_cln) + len(cff_obf - V2_CFF_POS), len(V2_CFF_POS - cff_obf))
    cr_ci = wilson_ci_95(len(V2_CFF_POS & cff_obf), len(V2_CFF_POS))

    print("\n[*] Mức hàm V2 (kết hợp clean_real làm negative stress-test, kèm Wilson 95% CI cho Recall):")
    print(f"    - String: TP={len(V2_STRING_POS & str_obf)}/4, P={sp}% R={sr}% {sr_ci} F1={sf1}%")
    print(f"    - MBA   : TP={len(V2_MBA_POS & mba_obf)}/4, fp={sorted((mba_obf - V2_MBA_POS) | mba_cln)} | P={mp}% R={mr}% {mr_ci} F1={mf1}%")
    print(f"    - CFF   : TP={len(V2_CFF_POS & cff_obf)}/4, P={cp}% R={cr}% {cr_ci} F1={cf1}%")

    print("\n" + "=" * 84)
    print("[*] [2/2] KIỂM THỬ ĐỘ NHẠY CẤU HÌNH (-O0/-O1/-O3 & ArithmeticOpt 1/2)")
    print("=" * 84)
    print(f"{'Cấu hình Build':<18} | {'STR':<14} | {'MBA':<14} | {'CFF':<14} | Kết quả")
    print("-" * 84)
    mx_ok = 0
    mx_rows = []
    for fname, label, es, em, ec in MATRIX_CASES:
        with open(os.path.join(MX_DIR, fname), "rb") as f:
            res = scanner.scan_elf_bytes(f.read(), fname)
        ps, pm, pc = res["string"]["detected"], res["mba"]["detected"], res["cff"]["detected"]
        ok = (ps == es) and (pm == em) and (pc == ec)
        if ok:
            mx_ok += 1
        s_lbl = f"{res['string']['status']}({len(res['string']['functions'])})"
        m_lbl = f"{res['mba']['status']}({len(res['mba']['functions'])})"
        c_lbl = f"{res['cff']['status']}({len(res['cff']['functions'])})"
        print(f"{label:<18} | {s_lbl:<14} | {m_lbl:<14} | {c_lbl:<14} | {'OK' if ok else 'SAI'}")
        mx_rows.append({
            "file": fname, "label": label, "ok": ok,
            "str": s_lbl, "mba": m_lbl, "cff": c_lbl,
            "mba_funcs": [x["function"] for x in res["mba"]["functions"]],
            "str_funcs": [x["function"] for x in res["string"]["functions"]],
            "cff_funcs": [x["function"] for x in res["cff"]["functions"]],
        })
    print("-" * 84)
    print(f"[*] Tổng hợp Ma trận cấu hình: {mx_ok}/{len(MATRIX_CASES)} file khớp kỳ vọng ({mx_ok/len(MATRIX_CASES)*100:.1f}%)")

    summary = {
        "v2_file_accuracy_pct": round(total_ok / 24 * 100, 1),
        "v2_file_correct": total_ok,
        "v2_file_metrics": file_metrics,
        "v2_func_metrics": {
            "string": {"tp": len(V2_STRING_POS & str_obf), "total_pos": 4, "p": sp, "r": sr, "f1": sf1, "miss": sorted(V2_STRING_POS - str_obf), "fp": sorted((str_obf - V2_STRING_POS) | str_cln)},
            "mba": {"tp": len(V2_MBA_POS & mba_obf), "total_pos": 4, "p": mp, "r": mr, "f1": mf1, "miss": sorted(V2_MBA_POS - mba_obf), "fp": sorted((mba_obf - V2_MBA_POS) | mba_cln)},
            "cff": {"tp": len(V2_CFF_POS & cff_obf), "total_pos": 4, "p": cp, "r": cr, "f1": cf1, "miss": sorted(V2_CFF_POS - cff_obf), "fp": sorted((cff_obf - V2_CFF_POS) | cff_cln)},
        },
        "matrix_correct": mx_ok,
        "matrix_total": len(MATRIX_CASES),
        "matrix_rows": mx_rows,
    }
    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-out")
    args = parser.parse_args()
    run_evaluation(args.json_out)
