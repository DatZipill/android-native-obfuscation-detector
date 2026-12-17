import scanner


def _insn(addr: int, mnem: str, op_str: str = "", target: int | None = None) -> dict:
    return {"addr": addr, "mnem": mnem, "op_str": op_str, "target": target}


def _make_mba_func(total_insns: int, logic_insns: int) -> list:
    insns = []
    for i in range(total_insns - 1):
        mnem = "eor" if i < logic_insns else "add"
        insns.append(_insn(0x1000 + i * 4, mnem, "w0, w0, w1"))
    insns.append(_insn(0x1000 + (total_insns - 1) * 4, "ret"))
    return [{"name": "syn_mba", "vaddr": 0x1000, "insns": insns, "data_refs": []}]


def test_mba_boundary_conditions():
    """Ranh giới MBA: 14 lệnh -> không bật; 15 lệnh + 20% -> không bật; 15 lệnh + 26.7% -> bật."""
    mba_14, _ = scanner._scan_mba_and_cff(_make_mba_func(14, 10))
    assert mba_14["detected"] is False  # < 15 lệnh

    mba_15_low, _ = scanner._scan_mba_and_cff(_make_mba_func(15, 3))
    assert mba_15_low["detected"] is False  # 3/15 = 20% < 25%

    mba_15_hit, _ = scanner._scan_mba_and_cff(_make_mba_func(15, 4))
    assert mba_15_hit["detected"] is True  # 4/15 = 26.7% >= 25%


def _build_synthetic_cff_cfg(
    has_entry_wrapper: bool,
    num_workers: int,
    back_edge_count: int,
    bypass_blocks: int = 0,
) -> list:
    """
    Dựng CFG ARM64 chuẩn xác số lượng Basic Block:
      - Mỗi dispatch node D_i chứa 1 lệnh rẽ điều kiện `b.eq w_i` (nên fallthrough tạo đúng 1 block kế tiếp).
      - Entry đi qua `D_0` (nếu có `has_entry_wrapper`, cộng thêm `bypass_blocks` nếu rẽ nhánh ngoài D_0).
      - `tail` là block `ret` cuối chuỗi D_i; `back_edge_count` worker đầu nhảy về `D_0`.
    Tổng basic block = int(has_entry_wrapper) + bypass_blocks + num_workers (D) + 1 (tail) + num_workers (w).
    """
    insns = []
    next_addr = 0x1000

    def alloc_blk(n_bytes=0x20):
        nonlocal next_addr
        a = next_addr
        next_addr += n_bytes
        return a

    entry_addr = alloc_blk() if has_entry_wrapper else None
    disp_addrs = [alloc_blk() for _ in range(num_workers)]
    tail_addr = alloc_blk()
    worker_addrs = [alloc_blk() for _ in range(num_workers)]
    bypass_addrs = [alloc_blk() for _ in range(bypass_blocks)]

    d0 = disp_addrs[0]
    if has_entry_wrapper:
        if bypass_addrs:
            insns.append(_insn(entry_addr, "cbz", "w0", target=bypass_addrs[0]))
            insns.append(_insn(entry_addr + 4, "b", "", target=d0))
        else:
            insns.append(_insn(entry_addr, "b", "", target=d0))

    for i, d_addr in enumerate(disp_addrs):
        # Mỗi lệnh b.eq kết thúc 1 basic block tại d_addr; lệnh kế tiếp là D_{i+1} hoặc tail_addr
        insns.append(_insn(d_addr, "b.eq", "", target=worker_addrs[i]))
    insns.append(_insn(tail_addr, "ret"))

    for i, w_addr in enumerate(worker_addrs):
        if i < back_edge_count:
            insns.append(_insn(w_addr, "b", "", target=d0))
        else:
            insns.append(_insn(w_addr, "ret"))

    for i, bp_addr in enumerate(bypass_addrs):
        if i + 1 < len(bypass_addrs):
            insns.append(_insn(bp_addr, "b", "", target=bypass_addrs[i + 1]))
        else:
            insns.append(_insn(bp_addr, "ret"))

    insns.sort(key=lambda x: x["addr"])
    return [{"name": "syn_cff", "vaddr": insns[0]["addr"], "insns": insns, "data_refs": []}]


def test_cff_boundary_conditions():
    """Ranh giới CFF: (10b,4back,90%dom)->bật; 3back->tắt; 9b->tắt; 75%dom->tắt."""
    # 1. Đạt ngưỡng: 1(entry) + 4(D) + 1(tail) + 4(workers) = 10 blocks, 4 back-edges, dom = 9/10 = 90%
    _, hit = scanner._scan_mba_and_cff(
        _build_synthetic_cff_cfg(has_entry_wrapper=True, num_workers=4, back_edge_count=4)
    )
    assert hit["detected"] is True
    assert hit["functions"][0]["total_blocks"] == 10
    assert hit["functions"][0]["back_edges"] == 4
    assert hit["functions"][0]["dom_ratio_pct"] == 90.0

    # 2. Thiếu back-edge: 10 blocks, chỉ 3 back-edges (< 4), dom = 90% -> KHÔNG bật
    _, low_be = scanner._scan_mba_and_cff(
        _build_synthetic_cff_cfg(has_entry_wrapper=True, num_workers=4, back_edge_count=3)
    )
    assert low_be["detected"] is False
    assert low_be["all_functions"][0]["total_blocks"] == 10
    assert low_be["all_functions"][0]["back_edges"] == 3

    # 3. Thiếu block: D_0 làm entry -> 4(D) + 1(tail) + 4(workers) = 9 blocks (< 10), 4 back-edges -> KHÔNG bật
    _, low_blk = scanner._scan_mba_and_cff(
        _build_synthetic_cff_cfg(has_entry_wrapper=False, num_workers=4, back_edge_count=4)
    )
    assert low_blk["detected"] is False
    assert low_blk["all_functions"][0]["total_blocks"] == 9

    # 4. Thiếu Dominator Subtree: thêm bypass (entry tách cbz+b = 2 blks + 1 bypass) -> 12 blocks, 4 back-edges, dom = 9/12 = 75% < 80% -> KHÔNG bật
    _, low_dom = scanner._scan_mba_and_cff(
        _build_synthetic_cff_cfg(has_entry_wrapper=True, num_workers=4, back_edge_count=4, bypass_blocks=1)
    )
    assert low_dom["detected"] is False
    assert low_dom["all_functions"][0]["total_blocks"] == 12
    assert low_dom["all_functions"][0]["back_edges"] == 4
    assert low_dom["all_functions"][0]["dom_ratio_pct"] == 75.0


def test_string_xref_boundary_conditions():
    """Ranh giới String XREF: cùng Loop-XOR nhưng chỉ CONFIRMED khi XREF trỏ đúng vùng Entropy > 5.5."""
    high_chunk = bytes(range(64))  # 64 byte khác nhau -> Entropy = 6.0 > 5.5 [0x2000..0x2040)
    zero_chunk = b"\x00" * 64      # Entropy = 0.0 [0x2040..0x2080)
    data_sections = [(".rodata", 0x2000, high_chunk + zero_chunk)]

    loop_xor_insns = [
        _insn(0x1000, "ldrb", "w2, [x0, x1]"),
        _insn(0x1004, "eor", "w2, w2, #0x5a"),
        _insn(0x1008, "b.ne", "", target=0x1000),
        _insn(0x100C, "ret"),
    ]
    straight_insns = [
        _insn(0x1000, "ldrb", "w2, [x0]"),
        _insn(0x1004, "eor", "w2, w2, #0x5a"),
        _insn(0x1008, "ret"),
    ]

    # Case 1: Loop-XOR + XREF trỏ đúng vào [0x2000..0x2040) -> CONFIRMED
    r_hit = scanner._scan_string_encryption(
        data_sections,
        [{"name": "f_hit", "vaddr": 0x1000, "insns": loop_xor_insns, "data_refs": [0x2008]}],
    )
    assert r_hit["status"] == "CONFIRMED" and r_hit["detected"] is True

    # Case 2: Loop-XOR + XREF trỏ vào vùng 0x00 ngoài cửa sổ entropy > 5.5 -> SUSPICIOUS
    r_miss_ref = scanner._scan_string_encryption(
        data_sections,
        [{"name": "f_wrong_ref", "vaddr": 0x1000, "insns": loop_xor_insns, "data_refs": [0x2048]}],
    )
    assert r_miss_ref["status"] == "SUSPICIOUS" and r_miss_ref["detected"] is False

    # Case 3: Loop-XOR không có XREF -> SUSPICIOUS
    r_no_ref = scanner._scan_string_encryption(
        data_sections,
        [{"name": "f_no_ref", "vaddr": 0x1000, "insns": loop_xor_insns, "data_refs": []}],
    )
    assert r_no_ref["status"] == "SUSPICIOUS" and r_no_ref["detected"] is False

    # Case 4: Có XREF nhưng không có vòng lặp -> SUSPICIOUS
    r_no_loop = scanner._scan_string_encryption(
        data_sections,
        [{"name": "f_no_loop", "vaddr": 0x1000, "insns": straight_insns, "data_refs": [0x2008]}],
    )
    assert r_no_loop["status"] == "SUSPICIOUS" and r_no_loop["detected"] is False
