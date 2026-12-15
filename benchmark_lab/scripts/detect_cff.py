# detect_cff.py - Ghidra Control Flow Flattening (CFF) Detector
# Phát hiện Dispatcher dựa trên Dominator Tree + Back-edge + Độ bao phủ Dom Subtree
# (Theo nguyên lý Tim Blazytko / Compiler Theory, tinh chỉnh cho O-MVLL)

from ghidra.program.model.block import BasicBlockModel
from ghidra.util.task import TaskMonitor

# Ngưỡng phát hiện CFF:
# - Hàm có ít nhất 10 basic block đi tới được từ Entry
# - Có ít nhất 4 back-edge (u -> h mà h dominate u) quay về cùng 1 Dispatcher h
# - Dispatcher h thống trị (dominate) >= 80% số basic block của hàm
MIN_FUNC_BLOCKS = 10
MIN_BACK_EDGES = 4
MIN_DOM_RATIO = 0.80


def build_reachable_cfg(func, bbm):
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
        return None, [], {}, {}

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

    # Lọc bỏ dead/unreachable block bằng BFS từ entry_addr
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
        succ[u] = succ[u] & reachable_set
        for v in succ[u]:
            pred[v].add(u)

    return entry_addr, reachable, succ, pred


def compute_dominators(entry, reachable, pred):
    """Tính Dominator Set cho từng block bằng Iterative Dataflow."""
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


def analyze_function_cff(func, bbm):
    """Tìm ứng viên Dispatcher có nhiều back-edge và độ bao phủ Dominator lớn nhất."""
    entry, reachable, _, pred = build_reachable_cfg(func, bbm)
    total_blocks = len(reachable)
    if entry is None or total_blocks < MIN_FUNC_BLOCKS:
        return total_blocks, None

    dom = compute_dominators(entry, reachable, pred)

    best = None
    for h in reachable:
        # Cạnh u -> h là back-edge khi và chỉ khi h dominate u
        back_srcs = [u for u in pred[h] if h in dom[u]]
        dominated = [u for u in reachable if h in dom[u]]
        dom_ratio = len(dominated) / float(total_blocks)
        cand = {
            "addr": h,
            "in_degree": len(pred[h]),
            "back_edges": len(back_srcs),
            "dom_subtree": len(dominated),
            "dom_ratio": dom_ratio,
        }
        if best is None or (cand["back_edges"], cand["dom_subtree"]) > (best["back_edges"], best["dom_subtree"]):
            best = cand

    return total_blocks, best


def main():
    print("\n" + "=" * 75)
    print("[*] CÔNG CỤ PHÁT HIỆN CONTROL FLOW FLATTENING (DOMINATOR + BACK-EDGE)")
    print(f"[*] Mục tiêu: {currentProgram.getName()}")
    print(
        f"[*] Ngưỡng: Blocks >= {MIN_FUNC_BLOCKS}, Back-edges >= {MIN_BACK_EDGES}, "
        f"Dom Subtree >= {MIN_DOM_RATIO * 100:.0f}%"
    )
    print("=" * 75)

    fm = currentProgram.getFunctionManager()
    bbm = BasicBlockModel(currentProgram)

    detected_funcs = []

    for func in fm.getFunctions(True):
        if func.isThunk() or func.isExternal():
            continue

        total_blocks, best = analyze_function_cff(func, bbm)
        if best is not None and best["back_edges"] >= MIN_BACK_EDGES and best["dom_ratio"] >= MIN_DOM_RATIO:
            detected_funcs.append((func.getName(), total_blocks, best))
            print(
                f"  [+] NGHI VẤN CFF: {func.getName():<24} | {total_blocks:>2} blks | "
                f"Dispatcher {best['addr']} | back-edges={best['back_edges']:>2} | "
                f"dom={best['dom_subtree']}/{total_blocks} ({best['dom_ratio'] * 100:.1f}%)"
            )

    print("-" * 75)
    if detected_funcs:
        print(f"🚨 KẾT LUẬN: PHÁT HIỆN CFF TRONG {len(detected_funcs)} HÀM")
    else:
        print("🟢 KẾT LUẬN: CLEAN (Sạch) - Không phát hiện cấu trúc Dispatcher CFF")
    print("=" * 75 + "\n")


main()
