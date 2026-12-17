# run_all_detectors.py - Ghidra Unified Obfuscation Detector Runner
# Chạy đồng thời 3 detector (String Encryption, MBA, CFF) trên 1 binary ELF .so
# Xuất báo cáo tổng hợp dạng Text + JSON

import json
import math
import os
import sys
from collections import Counter
import jpype.types as J
from ghidra.program.model.block import BasicBlockModel
from ghidra.util.task import TaskMonitor

# --- Ngưỡng cấu hình đồng bộ với 3 detector thành phần ---
ENTROPY_THRESHOLD = 5.5
ENTROPY_WINDOW_SIZE = 64
ENTROPY_STEP = 16
TARGET_SECTIONS = [".rodata", ".data", ".data.rel.ro"]

LOGIC_MNEMONICS = {
    "and", "ands", "orr", "orn", "eor", "eon", "bic", "bics", "mvn", "tst",
    "lsl", "lsr", "asr", "ror",
}
MBA_MIN_BLOCK_INSNS = 15
MBA_LOGIC_RATIO = 0.25

CFF_MIN_FUNC_BLOCKS = 10
CFF_MIN_BACK_EDGES = 4
CFF_MIN_DOM_RATIO = 0.80


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total_len = len(data)
    counts = Counter(data)
    return -sum((c / total_len) * math.log2(c / total_len) for c in counts.values())


def detect_string_encryption():
    """Detector 1: Shannon Entropy (64B sliding window) + Loop-XOR + XREF tới vùng entropy cao."""
    mem = currentProgram.getMemory()
    max_entropy = 0.0
    high_ent_ranges = []

    for block in mem.getBlocks():
        if block.getName() in TARGET_SECTIONS and block.getSize() > 0:
            size = block.getSize()
            base_off = block.getStart().getOffset()
            buf = J.JByte[size]
            block.getBytes(block.getStart(), buf)
            raw = bytes([x & 0xFF for x in buf])

            if len(raw) >= ENTROPY_WINDOW_SIZE:
                for i in range(0, len(raw) - ENTROPY_WINDOW_SIZE + 1, ENTROPY_STEP):
                    ent = calculate_entropy(raw[i : i + ENTROPY_WINDOW_SIZE])
                    if ent > max_entropy:
                        max_entropy = ent
                    if ent > ENTROPY_THRESHOLD:
                        high_ent_ranges.append((base_off + i, base_off + i + ENTROPY_WINDOW_SIZE))
            else:
                ent = calculate_entropy(raw)
                max_entropy = max(max_entropy, ent)
                if ent > ENTROPY_THRESHOLD:
                    high_ent_ranges.append((base_off, base_off + len(raw)))

    sig_entropy = max_entropy > ENTROPY_THRESHOLD

    def _in_high_entropy(addr_off: int) -> bool:
        return any(lo <= addr_off < hi for lo, hi in high_ent_ranges)

    fm = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()
    loop_xor_funcs = []
    xref_matched_funcs = []

    for func in fm.getFunctions(True):
        if func.isThunk() or func.isExternal():
            continue
        has_loop_xor = False
        has_high_xref = False
        for ins in listing.getInstructions(func.getBody(), True):
            for ref in ins.getReferencesFrom():
                if not ref.getReferenceType().isCall() and _in_high_entropy(ref.getToAddress().getOffset()):
                    has_high_xref = True
            if has_loop_xor:
                continue
            flows = ins.getFlows()
            if not flows:
                continue
            cur_addr = ins.getAddress()
            for target_addr in flows:
                if target_addr < cur_addr:
                    has_xor = False
                    has_byte_op = False
                    check_ins = listing.getInstructionAt(target_addr)
                    while check_ins and check_ins.getAddress() <= cur_addr:
                        mnem = check_ins.getMnemonicString().lower()
                        if "eor" in mnem or "xor" in mnem:
                            has_xor = True
                        if "ldrb" in mnem or "strb" in mnem:
                            has_byte_op = True
                        check_ins = check_ins.getNext()
                    if has_xor and has_byte_op:
                        has_loop_xor = True
                        break
        if has_loop_xor:
            fn_name = func.getName()
            loop_xor_funcs.append(fn_name)
            if has_high_xref:
                xref_matched_funcs.append(fn_name)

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
        "max_entropy_64b": round(max_entropy, 4),
        "entropy_signal": sig_entropy,
        "loop_xor_signal": sig_loop,
        "xref_signal": sig_xref,
        "functions": xref_matched_funcs,
        "loop_xor_functions": loop_xor_funcs,
    }


def detect_mba(bbm):
    """Detector 2: Tỷ lệ lệnh Logic/Bitwise/Shift trên Basic Block >= 15 lệnh."""
    fm = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()
    flagged_funcs = []

    for func in fm.getFunctions(True):
        if func.isThunk() or func.isExternal():
            continue
        blocks = bbm.getCodeBlocksContaining(func.getBody(), TaskMonitor.DUMMY)
        best = None
        while blocks.hasNext():
            bb = blocks.next()
            total = 0
            logic = 0
            for ins in listing.getInstructions(bb, True):
                total += 1
                if ins.getMnemonicString().lower() in LOGIC_MNEMONICS:
                    logic += 1
            if total >= MBA_MIN_BLOCK_INSNS:
                ratio = logic / float(total)
                if ratio >= MBA_LOGIC_RATIO and (best is None or ratio > best["ratio"]):
                    best = {
                        "function": func.getName(),
                        "block_addr": str(bb.getFirstStartAddress()),
                        "logic_insns": logic,
                        "total_insns": total,
                        "ratio": round(ratio, 4),
                    }
        if best is not None:
            flagged_funcs.append(best)

    return {
        "status": "CONFIRMED" if flagged_funcs else "CLEAN",
        "detected": len(flagged_funcs) > 0,
        "functions": flagged_funcs,
    }


def _build_reachable_cfg(func, bbm):
    """Dựng đồ thị CFG nội hàm gồm các block đi tới được từ Entry."""
    blocks_iter = bbm.getCodeBlocksContaining(func.getBody(), TaskMonitor.DUMMY)
    blocks_by_addr = {}
    entry_addr = None
    func_entry = func.getEntryPoint()

    while blocks_iter.hasNext():
        bb = blocks_iter.next()
        addr = str(bb.getFirstStartAddress())
        blocks_by_addr[addr] = bb
        if bb.contains(func_entry):
            entry_addr = addr

    if not blocks_by_addr:
        return None, [], {}
    if entry_addr is None:
        entry_addr = sorted(blocks_by_addr.keys())[0]

    succ = {addr: set() for addr in blocks_by_addr}
    for addr, bb in blocks_by_addr.items():
        dest_iter = bb.getDestinations(TaskMonitor.DUMMY)
        while dest_iter.hasNext():
            ref = dest_iter.next()
            if ref.getFlowType().isCall():
                continue
            dst_blk = ref.getDestinationBlock()
            if dst_blk is not None:
                dst_addr = str(dst_blk.getFirstStartAddress())
                if dst_addr in blocks_by_addr:
                    succ[addr].add(dst_addr)

    reachable = []
    visited = {entry_addr}
    queue = [entry_addr]
    while queue:
        cur = queue.pop(0)
        reachable.append(cur)
        for nxt in succ[cur]:
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)

    reachable_set = set(reachable)
    pred = {addr: set() for addr in reachable}
    for u in reachable:
        for v in succ[u]:
            if v in reachable_set:
                pred[v].add(u)

    return entry_addr, reachable, pred


def _compute_dominators(entry, reachable, pred):
    """Tính Dominator Set bằng Iterative Dataflow."""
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


def detect_cff(bbm):
    """Detector 3: Dominator Tree + Back-edges >= 4 + Dom Subtree >= 80%."""
    fm = currentProgram.getFunctionManager()
    flagged_funcs = []

    for func in fm.getFunctions(True):
        if func.isThunk() or func.isExternal():
            continue
        entry, reachable, pred = _build_reachable_cfg(func, bbm)
        total_blocks = len(reachable)
        if entry is None or total_blocks < CFF_MIN_FUNC_BLOCKS:
            continue

        dom = _compute_dominators(entry, reachable, pred)
        best = None
        for h in reachable:
            back_edges = sum(1 for u in pred[h] if h in dom[u])
            dom_subtree = sum(1 for u in reachable if h in dom[u])
            dom_ratio = dom_subtree / float(total_blocks)
            cand = (back_edges, dom_subtree, dom_ratio, len(pred[h]), h)
            if best is None or (cand[0], cand[1]) > (best[0], best[1]):
                best = cand

        if best is not None and best[0] >= CFF_MIN_BACK_EDGES and best[2] >= CFF_MIN_DOM_RATIO:
            flagged_funcs.append({
                "function": func.getName(),
                "total_blocks": total_blocks,
                "dispatcher_addr": best[4],
                "back_edges": best[0],
                "dom_subtree": best[1],
                "dom_ratio_pct": round(best[2] * 100, 1),
                "max_in_degree": best[3],
            })

    return {
        "status": "CONFIRMED" if flagged_funcs else "CLEAN",
        "detected": len(flagged_funcs) > 0,
        "functions": flagged_funcs,
    }


def main():
    prog_name = currentProgram.getName()
    bbm = BasicBlockModel(currentProgram)

    report = {
        "program": prog_name,
        "detectors": {
            "string_encryption": detect_string_encryption(),
            "mba": detect_mba(bbm),
            "cff": detect_cff(bbm),
        },
    }

    print("\n" + "=" * 70)
    print(f"[*] BÁO CÁO TỔNG HỢP OBFUSCATION DETECTOR: {prog_name}")
    print("=" * 70)
    for name, res in report["detectors"].items():
        icon = "🚨" if res["detected"] else ("⚠️" if res["status"] == "SUSPICIOUS" else "🟢")
        print(f"  {icon} {name:<20}: {res['status']:<10} (số hàm: {len(res['functions'])})")
    print("-" * 70)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print("=" * 70 + "\n")

    # Ghi kết quả JSON ra tham số dòng lệnh getScriptArgs()[0] / sys.argv[1] (khi chạy headless),
    # hoặc fallback về benchmark_lab/reports/scan_<prog_name>.json khi chạy từ GUI.
    script_args = []
    try:
        script_args = list(getScriptArgs())
    except NameError:
        pass
    if not script_args and len(sys.argv) > 1:
        script_args = sys.argv[1:]

    if script_args and script_args[0]:
        json_path = script_args[0]
        parent = os.path.dirname(os.path.abspath(json_path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"[*] Đã lưu báo cáo JSON tại: {json_path}")
    else:
        out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports")
        if os.path.isdir(out_dir):
            json_path = os.path.join(out_dir, f"scan_{prog_name}.json")
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"[*] Đã lưu báo cáo JSON tại: {json_path}")


main()
