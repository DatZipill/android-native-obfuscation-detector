import os

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from capstone.arm64 import ARM64_OP_IMM

from conftest import ROOT_DIR
import eval_v2_and_matrix
import scanner


def _scan(rel_dir: str, fname: str) -> dict:
    path = os.path.join(ROOT_DIR, "benchmark_lab", rel_dir, fname)
    with open(path, "rb") as f:
        return scanner.scan_elf_bytes(f.read(), fname)


def test_original_calibration_benchmark_6_files():
    """6 file benchmark hiệu chỉnh gốc (9 hàm) đạt 100% mức file cho cả 3 detector."""
    truth = [
        ("libbench_string_clean.so", False, False, False),
        ("libbench_string_obf.so", True, False, False),
        ("libbench_mba_clean.so", False, False, False),
        ("libbench_mba_obf.so", False, True, False),
        ("libbench_cff_clean.so", False, False, False),
        ("libbench_cff_obf.so", False, False, True),
    ]
    for fname, es, em, ec in truth:
        res = _scan("output", fname)
        assert res["string"]["detected"] is es, fname
        assert res["mba"]["detected"] is em, fname
        assert res["cff"]["detected"] is ec, fname


def test_validation_round1_results_and_xref_filter():
    """Tập kiểm thử Vòng 1 (output_heldout/): CFF 8/8 (Dominator), String XREF chặn hs_buffer_checksum."""
    res_cff_clean = _scan("output_heldout", "libheldout_cff_clean.so")
    assert res_cff_clean["cff"]["detected"] is False  # Không còn FP trên hc_protocol_parser

    res_str_obf = _scan("output_heldout", "libheldout_string_obf.so")
    assert res_str_obf["string"]["detected"] is True
    xref_funcs = {x["function"] for x in res_str_obf["string"]["functions"]}
    loop_funcs = {x["function"] for x in res_str_obf["string"]["loop_xor_functions"]}
    assert "hs_buffer_checksum" in loop_funcs
    assert "hs_buffer_checksum" not in xref_funcs  # XREF loại bỏ hàm checksum sạch
    assert xref_funcs == {"hs_http_headers", "hs_error_lookup_table", "hs_config_builder"}


def test_blind_v2_independent_benchmark():
    """Tập Độc lập Vòng 2 (8 files, 17 hàm mới): giữ nguyên kết quả thực nghiệm khóa ngưỡng."""
    summary = eval_v2_and_matrix.run_evaluation()
    assert summary["v2_file_correct"] == 23
    assert summary["v2_file_metrics"]["str"]["acc"] == 100.0
    assert summary["v2_file_metrics"]["cff"]["acc"] == 100.0
    assert summary["v2_func_metrics"]["string"]["p"] == 100.0
    assert summary["v2_func_metrics"]["string"]["r"] == 100.0
    assert summary["v2_func_metrics"]["cff"]["p"] == 100.0
    assert summary["v2_func_metrics"]["cff"]["r"] == 100.0


def test_tbz_tbnz_forward_branch_not_misread_as_backward():
    """Regression test: tbnz/tbz (3 operands) lấy nhãn đích ở toán hạng cuối, không lấy bit index #0."""
    res = _scan("output_heldout", "libheldout_string_obf.so")
    loop_funcs = {x["function"] for x in res["string"]["loop_xor_functions"]}
    assert "hs_short_token" not in loop_funcs

    # Xác nhận thêm trực tiếp decoder
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    path = os.path.join(ROOT_DIR, "benchmark_lab", "output_heldout", "libheldout_string_obf.so")
    with open(path, "rb") as f:
        parsed = scanner.parse_elf64_aarch64(f.read())
    for fn, va, code in parsed["functions"]:
        if fn == "hs_short_token":
            for ins in md.disasm(code, va):
                if ins.mnemonic.lower() in ("tbz", "tbnz"):
                    assert ins.operands[-1].type == ARM64_OP_IMM
                    assert ins.operands[-1].imm > ins.address
