import ast
import os

from conftest import SCRIPTS_DIR
import scanner


def _read_ast(filename: str):
    path = os.path.join(SCRIPTS_DIR, filename)
    with open(path, encoding="utf-8") as f:
        return ast.parse(f.read(), filename=path)


def _extract_constants(filename: str) -> dict:
    tree = _read_ast(filename)
    consts = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                consts[node.targets[0].id] = ast.literal_eval(node.value)
            except Exception:
                pass
    return consts


def test_thresholds_sync_between_pyghidra_and_scanner():
    """Đảm bảo ngưỡng và section mục tiêu đồng bộ 100% giữa PyGhidra scripts và scanner.py."""
    rad = _extract_constants("run_all_detectors.py")
    mba = _extract_constants("detect_mba.py")
    cff = _extract_constants("detect_cff.py")

    assert rad["ENTROPY_THRESHOLD"] == scanner.ENTROPY_THRESHOLD == 5.5
    assert rad["ENTROPY_WINDOW_SIZE"] == scanner.ENTROPY_WINDOW == 64
    assert rad["ENTROPY_STEP"] == scanner.ENTROPY_STEP == 16
    assert tuple(rad["TARGET_SECTIONS"]) == scanner.TARGET_DATA_SECTIONS == (".rodata", ".data", ".data.rel.ro")

    assert rad["LOGIC_MNEMONICS"] == mba["LOGIC_MNEMONICS"] == scanner.LOGIC_MNEMONICS
    assert rad["MBA_MIN_BLOCK_INSNS"] == mba["MIN_BLOCK_INSNS"] == scanner.MBA_MIN_BLOCK_INSNS == 15
    assert rad["MBA_LOGIC_RATIO"] == mba["LOGIC_RATIO_THRESHOLD"] == scanner.MBA_LOGIC_RATIO == 0.25

    assert rad["CFF_MIN_FUNC_BLOCKS"] == cff["MIN_FUNC_BLOCKS"] == scanner.CFF_MIN_FUNC_BLOCKS == 10
    assert rad["CFF_MIN_BACK_EDGES"] == cff["MIN_BACK_EDGES"] == scanner.CFF_MIN_BACK_EDGES == 4
    assert rad["CFF_MIN_DOM_RATIO"] == cff["MIN_DOM_RATIO"] == scanner.CFF_MIN_DOM_RATIO == 0.80


def test_detect_string_targets_all_data_sections():
    """Kiểm tra detect_string.py không bị thiếu .data.rel.ro so với run_all_detectors.py."""
    path = os.path.join(SCRIPTS_DIR, "detect_string.py")
    with open(path, encoding="utf-8") as f:
        src = f.read()
    assert '".rodata", ".data", ".data.rel.ro"' in src
    assert "getReferencesFrom" in src
