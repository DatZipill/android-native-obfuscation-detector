# detect_mba.py - Ghidra MBA (Mixed Boolean-Arithmetic) Detector
# Phân tích tỷ lệ lệnh Logic/Bitwise/Shift trên từng Basic Block qua BasicBlockModel

from ghidra.program.model.block import BasicBlockModel
from ghidra.util.task import TaskMonitor

# Tập mnemonic các lệnh Logic / Bitwise / Shift (ARM64 + x86/x64)
LOGIC_MNEMONICS = {
    # ARM64 bitwise & logic
    "and", "ands", "orr", "orn", "eor", "eon", "bic", "bics", "mvn", "tst",
    # ARM64 shift & rotate
    "lsl", "lsr", "asr", "ror",
    # x86/x64 tương đương (để script chạy đa kiến trúc)
    "or", "xor", "not", "test", "shl", "shr", "sal", "sar", "rol",
}

# Ngưỡng phát hiện MBA trên 1 Basic Block:
# - Tối thiểu 15 lệnh trong block để tránh dương tính giả ở hàm nhỏ/stub
# - Tỷ lệ lệnh logic >= 25% tổng số lệnh trong block
MIN_BLOCK_INSNS = 15
LOGIC_RATIO_THRESHOLD = 0.25


def analyze_function_mba(func, bbm, listing):
    """Duyệt mọi basic block trong hàm, trả về thông tin block có tỷ lệ logic cao nhất."""
    blocks = bbm.getCodeBlocksContaining(func.getBody(), TaskMonitor.DUMMY)
    best_block = None
    flagged_blocks = []

    while blocks.hasNext():
        bb = blocks.next()
        total_insns = 0
        logic_insns = 0

        ins_iter = listing.getInstructions(bb, True)
        for ins in ins_iter:
            total_insns += 1
            mnem = ins.getMnemonicString().lower()
            if mnem in LOGIC_MNEMONICS:
                logic_insns += 1

        if total_insns == 0:
            continue

        ratio = logic_insns / float(total_insns)
        info = {
            "start": str(bb.getFirstStartAddress()),
            "total": total_insns,
            "logic": logic_insns,
            "ratio": ratio,
        }

        if best_block is None or (ratio > best_block["ratio"] and total_insns >= MIN_BLOCK_INSNS):
            if total_insns >= MIN_BLOCK_INSNS:
                best_block = info

        if total_insns >= MIN_BLOCK_INSNS and ratio >= LOGIC_RATIO_THRESHOLD:
            flagged_blocks.append(info)

    return flagged_blocks, best_block


def main():
    print("\n" + "=" * 70)
    print("[*] CÔNG CỤ PHÁT HIỆN MBA (MIXED BOOLEAN-ARITHMETIC DETECTOR)")
    print(f"[*] Mục tiêu: {currentProgram.getName()}")
    print(f"[*] Ngưỡng: Block >= {MIN_BLOCK_INSNS} lệnh & Tỷ lệ Logic >= {LOGIC_RATIO_THRESHOLD * 100:.0f}%")
    print("=" * 70)

    fm = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()
    bbm = BasicBlockModel(currentProgram)

    detected_funcs = []

    for func in fm.getFunctions(True):
        if func.isThunk() or func.isExternal():
            continue

        flagged_blocks, best_block = analyze_function_mba(func, bbm, listing)
        if flagged_blocks:
            top = max(flagged_blocks, key=lambda b: b["ratio"])
            detected_funcs.append((func.getName(), top, len(flagged_blocks)))
            print(
                f"  [+] NGHI VẤN MBA: {func.getName():<24} | "
                f"Block {top['start']} | {top['logic']}/{top['total']} lệnh logic "
                f"({top['ratio'] * 100:.1f}%)"
            )

    print("-" * 70)
    if detected_funcs:
        print(f"🚨 KẾT LUẬN: PHÁT HIỆN MBA TRONG {len(detected_funcs)} HÀM")
    else:
        print("🟢 KẾT LUẬN: CLEAN (Sạch) - Không phát hiện biểu thức MBA bất thường")
    print("=" * 70 + "\n")


main()
