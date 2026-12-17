"""
scanner.py - Lõi phân tích tĩnh ELF64 ARM64 cho Web UI.

Sử dụng thuần Python + Capstone (không phụ thuộc JVM Ghidra) để quét nhanh (< 1s)
trên cùng bộ ngưỡng với các script PyGhidra (detect_string.py, detect_mba.py, detect_cff.py):
- String Encryption: Shannon Entropy (cửa sổ trượt 64B > 5.5) + Pattern Loop-XOR
- MBA: Basic Block >= 15 lệnh & tỷ lệ lệnh logic/bitwise/shift >= 25%
- CFF: Hàm >= 10 Basic Block, >= 4 Back-edge & Dom Subtree >= 80% (Dominator Tree)
"""

import math
import os
import struct
import sys
import time
from collections import Counter

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

# Cho phép import verify_mba_z3.py từ thư mục scripts để tái sử dụng bộ Z3
SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

# --- Ngưỡng phân loại đồng bộ với Tuần 2-5 ---
ENTROPY_THRESHOLD = 5.5
ENTROPY_WINDOW = 64
ENTROPY_STEP = 16
TARGET_DATA_SECTIONS = (".rodata", ".data", ".data.rel.ro")

LOGIC_MNEMONICS = {
    "and", "ands", "orr", "orn", "eor", "eon", "bic", "bics", "mvn", "tst",
    "lsl", "lsr", "asr", "ror",
}
BRANCH_MNEMONICS = {"b", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz"}
CRT_STUBS = {
    "__on_dlclose", "__on_dlclose_late", "__emutls_unregister_key",
    "__atexit_handler_wrapper", "atexit", "pthread_atfork",
}

MBA_MIN_BLOCK_INSNS = 15
MBA_LOGIC_RATIO = 0.25
CFF_MIN_FUNC_BLOCKS = 10
CFF_MIN_BACK_EDGES = 4
CFF_MIN_DOM_RATIO = 0.80


def calculate_entropy(data: bytes) -> float:
    """Tính Shannon Entropy (bit/byte) cho một đoạn dữ liệu byte."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_branch(mnem: str) -> bool:
    return mnem in BRANCH_MNEMONICS or mnem.startswith("b.")


def _read_cstr(data: bytes, table_off: int, str_off: int) -> str:
    start = table_off + str_off
    end = data.find(b"\x00", start)
    if end == -1:
        return ""
    return data[start:end].decode("utf-8", errors="replace")


def parse_elf64_aarch64(data: bytes) -> dict:
    """Đọc header ELF64 little-endian AArch64, các section dữ liệu và danh sách hàm."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("File không đúng định dạng ELF.")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("Chỉ hỗ trợ ELF64 little-endian.")
    (e_machine,) = struct.unpack_from("<H", data, 0x12)
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"Hiện chỉ hỗ trợ kiến trúc ARM64/AArch64 (e_machine={e_machine}).")

    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if e_shoff == 0 or e_shnum == 0:
        raise ValueError("File ELF không có Section Header Table.")

    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = shdrs[e_shstrndx][4]
    sections = {_read_cstr(data, shstr_off, s[0]): s for s in shdrs}

    # Lấy dữ liệu các section .rodata, .data, .data.rel.ro
    data_sections = []
    for name in TARGET_DATA_SECTIONS:
        if name in sections:
            sec = sections[name]
            off, size = sec[4], sec[5]
            if sec[1] != 8 and size > 0 and off + size <= len(data):  # SHT_NOBITS = 8
                data_sections.append((name, sec[3], data[off : off + size]))

    # Lấy các hàm trong .text
    functions = []
    if ".text" in sections:
        text = sections[".text"]
        text_vaddr, text_off, text_size = text[3], text[4], text[5]
        sym_sec = sections.get(".symtab") or sections.get(".dynsym")
        if sym_sec is not None:
            str_off = shdrs[sym_sec[6]][4]
            sym_off, sym_sz, sym_ent = sym_sec[4], sym_sec[5], sym_sec[9]
            seen = set()
            for off in range(sym_off, sym_off + sym_sz, sym_ent):
                st_name, st_info, _, _, st_val, st_sz = struct.unpack_from("<IBBHQQ", data, off)
                if (st_info & 0xF) == 2 and st_sz > 0 and text_vaddr <= st_val < text_vaddr + text_size:
                    fn_name = _read_cstr(data, str_off, st_name)
                    if fn_name in CRT_STUBS or fn_name in seen:
                        continue
                    file_off = text_off + (st_val - text_vaddr)
                    if file_off + st_sz <= len(data):
                        seen.add(fn_name)
                        functions.append((fn_name, st_val, data[file_off : file_off + st_sz]))

    functions.sort(key=lambda item: item[1])
    return {"data_sections": data_sections, "functions": functions}


def _disassemble_functions(functions: list) -> list:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    disassembled = []
    for name, vaddr, code in functions:
        insns = []
        pages = {}
        data_refs = set()
        for ins in md.disasm(code, vaddr):
            mnem = ins.mnemonic.lower()
            ops = ins.operands
            target = None
            # Địa chỉ đích của lệnh nhánh ARM64 (b/b.cc/cbz/cbnz/tbz/tbnz) luôn nằm ở toán hạng cuối
            if _is_branch(mnem) and ops and ops[-1].type == ARM64_OP_IMM:
                target = ops[-1].imm

            # Truy vết tham chiếu dữ liệu ARM64 (adr, adrp + add/ldr)
            if mnem == "adrp" and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
                pages[ins.reg_name(ops[0].reg).lower()] = ops[1].imm
            elif mnem == "adr" and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
                dst = ins.reg_name(ops[0].reg).lower()
                pages[dst] = ops[1].imm
                data_refs.add(ops[1].imm)
            elif mnem == "add" and len(ops) >= 3 and ops[0].type == ARM64_OP_REG:
                dst = ins.reg_name(ops[0].reg).lower()
                if ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM:
                    src = ins.reg_name(ops[1].reg).lower()
                    if src in pages:
                        addr = pages[src] + ops[2].imm
                        data_refs.add(addr)
                        pages[dst] = addr
                    else:
                        pages.pop(dst, None)
                else:
                    pages.pop(dst, None)
            elif mnem.startswith("ldr") and len(ops) >= 2 and ops[1].type == ARM64_OP_MEM:
                base = ins.reg_name(ops[1].mem.base).lower() if ops[1].mem.base else ""
                if base in pages:
                    data_refs.add(pages[base] + ops[1].mem.disp)
                if ops[0].type == ARM64_OP_REG:
                    pages.pop(ins.reg_name(ops[0].reg).lower(), None)
            elif mnem in ("bl", "blr"):
                for r in [f"x{i}" for i in range(19)]:
                    pages.pop(r, None)
            elif ops and ops[0].type == ARM64_OP_REG and not _is_branch(mnem) and not mnem.startswith("st"):
                pages.pop(ins.reg_name(ops[0].reg).lower(), None)

            insns.append({
                "addr": ins.address,
                "mnem": mnem,
                "op_str": ins.op_str,
                "target": target,
            })
        if insns:
            disassembled.append({
                "name": name,
                "vaddr": vaddr,
                "insns": insns,
                "data_refs": sorted(data_refs),
            })
    return disassembled


def _scan_string_encryption(data_sections: list, dis_funcs: list) -> dict:
    max_entropy = 0.0
    section_stats = []
    entropy_series = []
    high_ent_ranges = []

    for sec_name, vaddr, raw in data_sections:
        avg_ent = calculate_entropy(raw)
        sec_max = 0.0
        if len(raw) >= ENTROPY_WINDOW:
            for i in range(0, len(raw) - ENTROPY_WINDOW + 1, ENTROPY_STEP):
                ent = calculate_entropy(raw[i : i + ENTROPY_WINDOW])
                if ent > sec_max:
                    sec_max = ent
                if ent > ENTROPY_THRESHOLD:
                    high_ent_ranges.append((vaddr + i, vaddr + i + ENTROPY_WINDOW))
                entropy_series.append({
                    "section": sec_name,
                    "offset": f"0x{vaddr + i:x}",
                    "value": round(ent, 4),
                })
        else:
            sec_max = avg_ent
            if sec_max > ENTROPY_THRESHOLD and len(raw) > 0:
                high_ent_ranges.append((vaddr, vaddr + len(raw)))
            entropy_series.append({
                "section": sec_name,
                "offset": f"0x{vaddr:x}",
                "value": round(sec_max, 4),
            })

        if sec_max > max_entropy:
            max_entropy = sec_max
        section_stats.append({
            "section": sec_name,
            "size": len(raw),
            "avg_entropy": round(avg_ent, 4),
            "max_entropy": round(sec_max, 4),
        })

    # Giới hạn số điểm vẽ chart để trình duyệt render nhanh khi file lớn
    if len(entropy_series) > 250:
        stride = max(1, len(entropy_series) // 250)
        entropy_series = entropy_series[::stride]

    sig_entropy = max_entropy > ENTROPY_THRESHOLD

    def _in_high_entropy(addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in high_ent_ranges)

    loop_xor_funcs = []
    xref_matched_funcs = []
    for func in dis_funcs:
        insns = func["insns"]
        for ins in insns:
            t = ins["target"]
            if t is not None and ins["mnem"] not in ("bl", "blr") and t < ins["addr"]:
                body = [x for x in insns if t <= x["addr"] <= ins["addr"]]
                has_xor = any("eor" in x["mnem"] or "xor" in x["mnem"] for x in body)
                has_byte = any("ldrb" in x["mnem"] or "strb" in x["mnem"] for x in body)
                if has_xor and has_byte:
                    hi_refs = [f"0x{r:x}" for r in func.get("data_refs", []) if _in_high_entropy(r)]
                    entry = {
                        "function": func["name"],
                        "loop_start": f"0x{t:x}",
                        "branch_addr": f"0x{ins['addr']:x}",
                        "xref_targets": hi_refs[:5],
                    }
                    loop_xor_funcs.append(entry)
                    if hi_refs:
                        xref_matched_funcs.append(entry)
                    break

    sig_loop = len(loop_xor_funcs) > 0
    sig_xref = len(xref_matched_funcs) > 0
    if sig_entropy and sig_xref:
        status = "CONFIRMED"
    elif sig_entropy or sig_loop:
        status = "SUSPICIOUS"
    else:
        status = "CLEAN"

    return {
        "status": status,
        "detected": sig_entropy and sig_xref,
        "entropy_signal": sig_entropy,
        "loop_xor_signal": sig_loop,
        "xref_signal": sig_xref,
        "max_entropy_64b": round(max_entropy, 4),
        "threshold": ENTROPY_THRESHOLD,
        "sections": section_stats,
        "entropy_series": entropy_series,
        "functions": xref_matched_funcs,
        "loop_xor_functions": loop_xor_funcs,
    }


def _build_basic_blocks(insns: list) -> tuple:
    """Chia danh sách lệnh của 1 hàm thành Basic Blocks và dựng cạnh succ/pred."""
    addr_set = {x["addr"] for x in insns}
    leaders = {insns[0]["addr"]}
    for i, ins in enumerate(insns):
        if _is_branch(ins["mnem"]) and ins["mnem"] not in ("bl", "blr"):
            if i + 1 < len(insns):
                leaders.add(insns[i + 1]["addr"])
            if ins["target"] is not None and ins["target"] in addr_set:
                leaders.add(ins["target"])

    sorted_leaders = sorted(leaders)
    leader_set = set(sorted_leaders)
    addr_to_blk = {}
    blocks = {l: [] for l in sorted_leaders}
    cur = sorted_leaders[0]
    for ins in insns:
        if ins["addr"] in leader_set:
            cur = ins["addr"]
        addr_to_blk[ins["addr"]] = cur
        blocks[cur].append(ins)

    succ = {l: set() for l in sorted_leaders}
    pred = {l: set() for l in sorted_leaders}
    for i, l in enumerate(sorted_leaders):
        last = blocks[l][-1]
        if last["mnem"] not in ("b", "ret", "br") and i + 1 < len(sorted_leaders):
            nxt = sorted_leaders[i + 1]
            succ[l].add(nxt)
            pred[nxt].add(l)
        if _is_branch(last["mnem"]) and last["mnem"] not in ("bl", "blr", "ret", "br"):
            t = last["target"]
            if t is not None and t in addr_to_blk:
                tb = addr_to_blk[t]
                succ[l].add(tb)
                pred[tb].add(l)

    return sorted_leaders, blocks, succ, pred


def _compute_dominators(entry: int, reachable: list, pred: dict) -> dict:
    """Tính Dominator Set cho các block đi tới được bằng Iterative Dataflow."""
    all_nodes = set(reachable)
    dom = {b: set(all_nodes) for b in reachable}
    dom[entry] = {entry}
    changed = True
    while changed:
        changed = False
        for b in reachable:
            if b == entry:
                continue
            preds = [dom[p] for p in pred[b] if p in dom]
            if not preds:
                continue
            new_dom = set.intersection(*preds) | {b}
            if new_dom != dom[b]:
                dom[b] = new_dom
                changed = True
    return dom


def _scan_mba_and_cff(dis_funcs: list) -> tuple:
    mba_flagged = []
    mba_all = []
    cff_flagged = []
    cff_all = []

    for func in dis_funcs:
        insns = func["insns"]
        sorted_leaders, blocks, succ, pred = _build_basic_blocks(insns)

        # 1. Phân tích MBA
        best_blk = None
        for l in sorted_leaders:
            blk = blocks[l]
            tot = len(blk)
            log = sum(1 for x in blk if x["mnem"] in LOGIC_MNEMONICS)
            ratio = log / tot if tot else 0.0
            cand = {
                "function": func["name"],
                "block_addr": f"0x{l:x}",
                "logic_insns": log,
                "total_insns": tot,
                "ratio_pct": round(ratio * 100, 1),
                "flagged": tot >= MBA_MIN_BLOCK_INSNS and ratio >= MBA_LOGIC_RATIO,
            }
            if best_blk is None or (cand["flagged"], ratio, tot) > (best_blk["flagged"], best_blk["ratio_pct"] / 100.0, best_blk["total_insns"]):
                best_blk = cand
        if best_blk is not None:
            mba_all.append(best_blk)
            if best_blk["flagged"]:
                mba_flagged.append(best_blk)

        # 2. Phân tích CFF bằng Dominator Tree + Back-edge + Dom Subtree
        entry = sorted_leaders[0]
        reachable = []
        visited = {entry}
        queue = [entry]
        while queue:
            cur = queue.pop(0)
            reachable.append(cur)
            for nxt in succ[cur]:
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)

        dom = _compute_dominators(entry, reachable, pred)
        total_blks = len(reachable)

        best_cff = None
        for h in reachable:
            back_edges = sum(1 for u in pred[h] if u in dom and h in dom[u])
            dom_subtree = sum(1 for u in reachable if h in dom[u])
            dom_ratio = dom_subtree / total_blks if total_blks else 0.0
            cand = (back_edges, dom_subtree, dom_ratio, len(pred[h]), h)
            if best_cff is None or (cand[0], cand[1]) > (best_cff[0], best_cff[1]):
                best_cff = cand

        back_cnt, dom_sub, dom_ratio, in_deg, disp_addr = best_cff
        is_cff = (
            total_blks >= CFF_MIN_FUNC_BLOCKS
            and back_cnt >= CFF_MIN_BACK_EDGES
            and dom_ratio >= CFF_MIN_DOM_RATIO
        )
        cff_item = {
            "function": func["name"],
            "total_blocks": total_blks,
            "dispatcher_addr": f"0x{disp_addr:x}",
            "back_edges": back_cnt,
            "dom_subtree": dom_sub,
            "dom_ratio_pct": round(dom_ratio * 100, 1),
            "max_in_degree": in_deg,
            "flagged": is_cff,
        }
        cff_all.append(cff_item)
        if is_cff:
            cff_flagged.append(cff_item)

    mba_res = {
        "status": "CONFIRMED" if mba_flagged else "CLEAN",
        "detected": len(mba_flagged) > 0,
        "min_block_insns": MBA_MIN_BLOCK_INSNS,
        "ratio_threshold_pct": int(MBA_LOGIC_RATIO * 100),
        "functions": mba_flagged,
        "all_functions": mba_all,
    }
    cff_res = {
        "status": "CONFIRMED" if cff_flagged else "CLEAN",
        "detected": len(cff_flagged) > 0,
        "min_func_blocks": CFF_MIN_FUNC_BLOCKS,
        "min_back_edges": CFF_MIN_BACK_EDGES,
        "min_dom_ratio_pct": int(CFF_MIN_DOM_RATIO * 100),
        "functions": cff_flagged,
        "all_functions": cff_all,
    }
    return mba_res, cff_res


def scan_elf_bytes(data: bytes, filename: str) -> dict:
    """Chạy toàn bộ pipeline 3 detector trên dữ liệu byte của file .so."""
    t0 = time.time()
    parsed = parse_elf64_aarch64(data)
    dis_funcs = _disassemble_functions(parsed["functions"])

    str_res = _scan_string_encryption(parsed["data_sections"], dis_funcs)
    mba_res, cff_res = _scan_mba_and_cff(dis_funcs)
    elapsed_ms = round((time.time() - t0) * 1000, 1)

    return {
        "meta": {
            "filename": filename,
            "size_bytes": len(data),
            "function_count": len(dis_funcs),
            "scan_time_ms": elapsed_ms,
        },
        "string": str_res,
        "mba": mba_res,
        "cff": cff_res,
    }


def run_z3_verification() -> dict:
    """Chạy kiểm chứng Z3 (Tuần 6) trên libbench_mba_obf.so và trả kết quả JSON."""
    import verify_mba_z3 as z3v

    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    so_path = os.path.join(base_dir, "output", "libbench_mba_obf.so")
    funcs = z3v.load_elf64_functions(so_path)

    a_e, b_e, c_e = ("var", "a"), ("var", "b"), ("var", "c")
    x_e, y_e = ("var", "x"), ("var", "y")
    a_z, b_z, c_z = z3v.BitVec("a", 32), z3v.BitVec("b", 32), z3v.BitVec("c", 32)
    x_z, y_z = z3v.BitVec("x", 32), z3v.BitVec("y", 32)

    specs = [
        (
            "mba_simple_ops",
            ["a", "b"],
            {"a": a_z, "b": b_z},
            "((a + b) ^ 0x5A5A5A5A) + (a * 3)",
            z3v.mba_add(z3v.mba_xor(z3v.mba_add(a_e, b_e), ("const", 0x5A5A5A5A)), z3v.mba_mulc(a_e, 3)),
        ),
        (
            "mba_polynomial_ops",
            ["x", "y"],
            {"x": x_z, "y": y_z},
            "((x * 5) + (y * 7)) + ((x - y) ^ 0x1337BEEF)",
            z3v.mba_add(z3v.mba_add(z3v.mba_mulc(x_e, 5), z3v.mba_mulc(y_e, 7)), z3v.mba_xor(z3v.mba_sub(x_e, y_e), ("const", 0x1337BEEF))),
        ),
        (
            "mba_bitwise_mix",
            ["a", "b", "c"],
            {"a": a_z, "b": b_z, "c": c_z},
            "((a + b) ^ (b - c)) + ((a * 3) + (c & 0xAA55AA55))",
            z3v.mba_add(
                z3v.mba_xor(z3v.mba_add(a_e, b_e), z3v.mba_sub(b_e, c_e)),
                z3v.mba_add(z3v.mba_mulc(a_e, 3), z3v.mba_and(c_e, ("const", 0xAA55AA55))),
            ),
        ),
    ]

    results = []
    for fn, anames, vmap, orig_str, spec_ast in specs:
        va, code = funcs[fn]
        t0 = time.time()
        obf_ast, insns = z3v.lift_arm64_normalized(code, va, anames)
        diff_ast = z3v.refine_disjoint_masks(z3v.mba_sub(obf_ast, spec_ast))
        s = z3v.Solver()
        s.add(z3v.ast_to_z3(diff_ast, vmap) != 0)
        res = s.check()
        results.append({
            "function": fn,
            "insns": insns,
            "orig_expr": orig_str,
            "z3_result": "UNSAT (Tương đương 100%)" if res == z3v.unsat else f"FAIL ({res})",
            "proved": res == z3v.unsat,
            "time_ms": round((time.time() - t0) * 1000, 1),
        })

    # Test phản chứng 1 bit
    va, code = funcs["mba_simple_ops"]
    obf_ast, _ = z3v.lift_arm64_normalized(code, va, ["a", "b"])
    wrong_spec = z3v.mba_add(z3v.mba_xor(z3v.mba_add(a_e, b_e), ("const", 0x5A5A5A5B)), z3v.mba_mulc(a_e, 3))
    diff_wrong = z3v.refine_disjoint_masks(z3v.mba_sub(obf_ast, wrong_spec))
    s_mut = z3v.Solver()
    s_mut.add(z3v.ast_to_z3(diff_wrong, {"a": a_z, "b": b_z}) != 0)
    counter_example = None
    if s_mut.check() == z3v.sat:
        m = s_mut.model()
        counter_example = f"a={z3v.eval_var(m, a_z):#x}, b={z3v.eval_var(m, b_z):#x}"

    return {
        "backend": z3v.Z3_BACKEND,
        "results": results,
        "mutation_test": {
            "description": "Đổi 1 bit hằng 0x5A5A5A5A -> 0x5A5A5A5B trên mba_simple_ops",
            "detected": counter_example is not None,
            "counter_example": counter_example,
        },
    }
