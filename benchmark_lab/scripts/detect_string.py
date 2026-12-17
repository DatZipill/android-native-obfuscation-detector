# detect_string.py - Ghidra String Encryption Detector
# Kết hợp 2 tín hiệu: Shannon Entropy (Dữ liệu) + Loop-XOR (Hành vi)
import math
from collections import Counter
import jpype.types as J

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total_len = len(data)
    counts = Counter(data)
    return -sum((c / total_len) * math.log2(c / total_len) for c in counts.values())

def check_entropy_signal():
    """Tín hiệu 1: Quét Max Entropy trên các phân vùng dữ liệu (.rodata, .data, .data.rel.ro)"""
    mem = currentProgram.getMemory()
    blocks = mem.getBlocks()
    target_sections = [".rodata", ".data", ".data.rel.ro"]

    max_entropy_found = 0.0
    window_size = 64
    high_ent_ranges = []

    for block in blocks:
        if block.getName() in target_sections and block.getSize() > 0:
            size = block.getSize()
            base_off = block.getStart().getOffset()
            buf = J.JByte[size]
            block.getBytes(block.getStart(), buf)
            raw = bytes([x & 0xFF for x in buf])

            if len(raw) >= window_size:
                for i in range(0, len(raw) - window_size + 1, 16):
                    ent = calculate_entropy(raw[i : i + window_size])
                    if ent > max_entropy_found:
                        max_entropy_found = ent
                    if ent > 5.5:
                        high_ent_ranges.append((base_off + i, base_off + i + window_size))
            else:
                ent = calculate_entropy(raw)
                max_entropy_found = max(max_entropy_found, ent)
                if ent > 5.5:
                    high_ent_ranges.append((base_off, base_off + len(raw)))

    # Ngưỡng phát hiện: Entropy cửa sổ 64B > 5.5
    is_high_entropy = max_entropy_found > 5.5
    return is_high_entropy, max_entropy_found, high_ent_ranges

def check_loop_xor_signal(high_ent_ranges):
    """Tín hiệu 2+3: Tìm hàm có Loop-XOR và XREF tham chiếu tới vùng entropy cao."""
    fm = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()
    loop_funcs = []
    xref_funcs = []

    def _in_high(addr_off):
        return any(lo <= addr_off < hi for lo, hi in high_ent_ranges)

    for func in fm.getFunctions(True):
        if func.isThunk() or func.isExternal():
            continue
        has_loop_xor = False
        has_high_xref = False
        for ins in listing.getInstructions(func.getBody(), True):
            for ref in ins.getReferencesFrom():
                if not ref.getReferenceType().isCall() and _in_high(ref.getToAddress().getOffset()):
                    has_high_xref = True
            if has_loop_xor:
                continue
            flows = ins.getFlows()
            if not flows:
                continue
            current_addr = ins.getAddress()
            for target_addr in flows:
                # Phát hiện vòng lặp nhảy ngược (Backward jump)
                if target_addr < current_addr:
                    has_xor = False
                    has_byte_op = False

                    check_ins = listing.getInstructionAt(target_addr)
                    while check_ins and check_ins.getAddress() <= current_addr:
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
            name = func.getName()
            loop_funcs.append(name)
            if has_high_xref:
                xref_funcs.append(name)

    return len(xref_funcs) > 0, xref_funcs, loop_funcs

def main():
    print("\n" + "=" * 65)
    print(f"[*] CÔNG CỤ PHÁT HIỆN LÀM RỐI CHUỖI (STRING ENCRYPTION + XREF)")
    print(f"[*] Mục tiêu: {currentProgram.getName()}")
    print("=" * 65)

    # 1. Chạy 2 tín hiệu + kiểm tra XREF
    sig1_flag, peak_entropy, high_ranges = check_entropy_signal()
    sig_xref, xref_funcs, loop_funcs = check_loop_xor_signal(high_ranges)

    print(f"[1] Tín hiệu Entropy dữ liệu : {'DƯƠNG TÍNH' if sig1_flag else 'ÂM TÍNH'} (Max 64B: {peak_entropy:.4f})")
    print(f"[2] Tín hiệu Hành vi Loop-XOR: {len(loop_funcs)} hàm ({loop_funcs})")
    print(f"[3] XREF tới vùng Entropy>5.5: {'DƯƠNG TÍNH' if sig_xref else 'ÂM TÍNH'} ({len(xref_funcs)} hàm: {xref_funcs})")
    print("-" * 65)

    # 2. Logic phân loại
    if sig1_flag and sig_xref:
        verdict = "🚨 PHÁT HIỆN: FILE CÓ SỬ DỤNG STRING ENCRYPTION (Độ tin cậy: CAO - XREF)"
    elif sig1_flag or len(loop_funcs) > 0:
        verdict = "⚠️ CẢNH BÁO (SUSPICIOUS): Có tín hiệu đơn lẻ nhưng chưa nối được XREF"
    else:
        verdict = "🟢 KẾT LUẬN: FILE SẠCH (CLEAN) - Không phát hiện làm rối chuỗi"

    print(verdict)
    print("=" * 65 + "\n")

main()
