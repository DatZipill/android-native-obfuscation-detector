import os

from conftest import ROOT_DIR
import scanner
import verify_mba_z3 as z3v


def test_z3_axioms_and_equivalence_and_mutation():
    """Kiểm chứng 6 tiên đề Z3, tương đương 32-bit UNSAT cho 3 hàm O-MVLL, và mutation SAT 1-bit."""
    z3v.certify_rewrite_axioms()
    z3_report = scanner.run_z3_verification()
    assert len(z3_report["results"]) == 3
    for row in z3_report["results"]:
        assert row["proved"] is True, row
    assert z3_report["mutation_test"]["detected"] is True
    assert "a=0x0" in z3_report["mutation_test"]["counter_example"]


def test_z3_normalizer_differential_fuzzing():
    """Differential fuzzing + Unicorn ARM64 CPU bảo đảm bộ rút gọn khớp 100% ARM64 thật và C++ gốc."""
    assert z3v.HAS_UNICORN is True
    so_path = os.path.join(ROOT_DIR, "benchmark_lab", "output", "libbench_mba_obf.so")
    funcs = z3v.load_elf64_functions(so_path)
    assert z3v.part4_differential_fuzzing(funcs, samples=500, seed=1337) == 0
