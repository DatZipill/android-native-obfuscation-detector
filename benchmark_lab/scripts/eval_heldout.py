#!/usr/bin/env python3
"""
eval_heldout.py - Đánh giá bộ 3 Detector trên Tập Kiểm thử Vòng 1 (Validation Round 1)
(Đã dùng tập này để phát hiện và nâng cấp CFF lên Dominator Tree + String XREF).
"""

import math
import os
import sys

WEB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "web"))
if WEB_DIR not in sys.path:
    sys.path.insert(0, WEB_DIR)

import scanner

HELD_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "output_heldout"))

# Ground truth mức file: (filename, expect_str, expect_mba, expect_cff)
FILE_TRUTH = [
    ("libheldout_string_clean.so", False, False, False),
    ("libheldout_string_obf.so", True, False, False),
    ("libheldout_mba_clean.so", False, False, False),
    ("libheldout_mba_obf.so", False, True, False),
    ("libheldout_cff_clean.so", False, False, False),
    ("libheldout_cff_obf.so", False, False, True),
    ("libheldout_hard_clean.so", False, False, False),
    ("libheldout_all_obf.so", True, True, True),
]

# Ground truth mức hàm trên các file đơn kỹ thuật + hard_clean
STRING_POS = {"hs_short_token", "hs_http_headers", "hs_error_lookup_table", "hs_config_builder"}
MBA_POS = {"hm_linear_affine", "hm_hash_step", "hm_crc_like_mix", "hm_loop_accumulator", "hm_branch_select"}
CFF_POS = {"hc_nested_validation", "hc_protocol_parser", "hc_binary_search", "hc_matrix_filter", "hc_tiny_gcd"}


def wilson_ci_95(k: int, n: int) -> tuple[float, float]:
    """Khoảng tin cậy Wilson 95% (trả về % [lo, hi]) phù hợp cho cỡ mẫu nhỏ."""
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
    return prec * 100, rec * 100, f1 * 100


def main():
    print("=" * 78)
    print("[*] ĐÁNH GIÁ TẬP KIỂM THỬ VÒNG 1 (VALIDATION ROUND 1 — 8 files, 18 hàm)")
    print(
        f"[*] Ngưỡng: STR(Ent>{scanner.ENTROPY_THRESHOLD} & Loop-XOR + XREF) | "
        f"MBA(>={scanner.MBA_MIN_BLOCK_INSNS} insns & >={int(scanner.MBA_LOGIC_RATIO*100)}%) | "
        f"CFF(>={scanner.CFF_MIN_FUNC_BLOCKS} blks, back_edges>={scanner.CFF_MIN_BACK_EDGES}, dom>={int(scanner.CFF_MIN_DOM_RATIO*100)}%)"
    )
    print("=" * 78)

    # 1. File-level evaluation (24 binary/detector judgments across 8 files)
    stats = {
        "str": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        "mba": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        "cff": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
    }

    print(f"{'File Held-out':<28} | {'STR':<12} | {'MBA':<12} | {'CFF':<12} | Kết quả")
    print("-" * 78)

    scans = {}
    for fname, exp_s, exp_m, exp_c in FILE_TRUTH:
        path = os.path.join(HELD_DIR, fname)
        with open(path, "rb") as f:
            res = scanner.scan_elf_bytes(f.read(), fname)
        scans[fname] = res

        pred_s = res["string"]["detected"]
        pred_m = res["mba"]["detected"]
        pred_c = res["cff"]["detected"]

        for key, pred, exp in (("str", pred_s, exp_s), ("mba", pred_m, exp_m), ("cff", pred_c, exp_c)):
            if pred and exp:
                stats[key]["tp"] += 1
            elif pred and not exp:
                stats[key]["fp"] += 1
            elif not pred and exp:
                stats[key]["fn"] += 1
            else:
                stats[key]["tn"] += 1

        ok = (pred_s == exp_s) and (pred_m == exp_m) and (pred_c == exp_c)
        s_lbl = f"{res['string']['status']}({len(res['string']['functions'])})"
        m_lbl = f"{res['mba']['status']}({len(res['mba']['functions'])})"
        c_lbl = f"{res['cff']['status']}({len(res['cff']['functions'])})"
        print(f"{fname:<28} | {s_lbl:<12} | {m_lbl:<12} | {c_lbl:<12} | {'OK' if ok else 'SAI'}")

    print("-" * 78)
    total_correct = sum(v["tp"] + v["tn"] for v in stats.values())
    total_judgments = sum(v["tp"] + v["fp"] + v["tn"] + v["fn"] for v in stats.values())
    lo, hi = wilson_ci_95(total_correct, total_judgments)
    print(f"[*] Tổng độ chính xác mức file (8 files x 3 detectors): {total_correct}/{total_judgments} ({total_correct/total_judgments*100:.1f}%, 95% CI: [{lo}%, {hi}%])")
    for k, label in (("str", "String Encryption"), ("mba", "MBA"), ("cff", "CFF")):
        v = stats[k]
        p, r, f1 = calc_prf(v["tp"], v["fp"], v["fn"])
        acc_n = v["tp"] + v["tn"]
        acc = acc_n / 8 * 100
        alo, ahi = wilson_ci_95(acc_n, 8)
        print(f"    - {label:<18}: Acc={acc:5.1f}% [{alo}-{ahi}%] | TP={v['tp']} FP={v['fp']} TN={v['tn']} FN={v['fn']} | P={p:.1f}% R={r:.1f}% F1={f1:.1f}%")

    # 2. Function-level evaluation trên 7 file (clean + single-pass + hard_clean)
    print("\n" + "=" * 78)
    print("[*] ĐÁNH GIÁ MỨC HÀM (18 hàm độc lập trên các bản đơn kỹ thuật & hard_clean)")
    print("=" * 78)

    # String (trên libheldout_string_obf + libheldout_string_clean + libheldout_hard_clean)
    str_obf_detected = {x["function"] for x in scans["libheldout_string_obf.so"]["string"]["functions"]}
    str_tp = len(STRING_POS & str_obf_detected)
    str_fn = len(STRING_POS - str_obf_detected)
    str_fp_in_obf = len(str_obf_detected - STRING_POS)  # hs_buffer_checksum không dùng chuỗi
    print(f"  String (libheldout_string_obf.so): TP={str_tp}/{len(STRING_POS)}, FN={str_fn}, FP_hàm_cùng_file={str_fp_in_obf} ({sorted(str_obf_detected - STRING_POS)})")

    # MBA (trên mba_clean, mba_obf, hard_clean)
    mba_obf_det = {x["function"] for x in scans["libheldout_mba_obf.so"]["mba"]["functions"]}
    mba_clean_det = {x["function"] for x in scans["libheldout_mba_clean.so"]["mba"]["functions"]}
    mba_hard_det = {x["function"] for x in scans["libheldout_hard_clean.so"]["mba"]["functions"]}
    mba_tp = len(MBA_POS & mba_obf_det)
    mba_fn = len(MBA_POS - mba_obf_det)
    mba_fp = len(mba_clean_det) + len(mba_hard_det)
    p, r, f1 = calc_prf(mba_tp, mba_fp, mba_fn)
    print(f"  MBA (mba_obf + clean + hard_clean): TP={mba_tp}/{len(MBA_POS)}, FN={mba_fn}, FP={mba_fp} ({sorted(mba_hard_det)}) | P={p:.1f}% R={r:.1f}% F1={f1:.1f}%")

    # CFF (trên cff_clean, cff_obf, hard_clean)
    cff_obf_det = {x["function"] for x in scans["libheldout_cff_obf.so"]["cff"]["functions"]}
    cff_clean_det = {x["function"] for x in scans["libheldout_cff_clean.so"]["cff"]["functions"]}
    cff_hard_det = {x["function"] for x in scans["libheldout_hard_clean.so"]["cff"]["functions"]}
    cff_tp = len(CFF_POS & cff_obf_det)
    cff_fn = len(CFF_POS - cff_obf_det)
    cff_fp = len(cff_clean_det) + len(cff_hard_det)
    p, r, f1 = calc_prf(cff_tp, cff_fp, cff_fn)
    print(f"  CFF (cff_obf + clean + hard_clean): TP={cff_tp}/{len(CFF_POS)}, FN={cff_fn} ({sorted(CFF_POS - cff_obf_det)}), FP={cff_fp} ({sorted(cff_clean_det)}) | P={p:.1f}% R={r:.1f}% F1={f1:.1f}%")
    print("=" * 78)


if __name__ == "__main__":
    main()
