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
    """Tín hiệu 1: Quét Max Entropy trên các phân vùng dữ liệu (.rodata, .data)"""
    mem = currentProgram.getMemory()
    blocks = mem.getBlocks()
    target_sections = [".rodata", ".data"]
    
    max_entropy_found = 0.0
    window_size = 64
    
    for block in blocks:
        if block.getName() in target_sections and block.getSize() > 0:
            size = block.getSize()
            buf = J.JByte[size]
            block.getBytes(block.getStart(), buf)
            raw = bytes([x & 0xFF for x in buf])
            
            if len(raw) >= window_size:
                for i in range(0, len(raw) - window_size + 1, 16):
                    ent = calculate_entropy(raw[i : i + window_size])
                    if ent > max_entropy_found:
                        max_entropy_found = ent
            else:
                max_entropy_found = max(max_entropy_found, calculate_entropy(raw))
                
    # Ngưỡng phát hiện: Entropy cửa sổ 64B > 5.5
    is_high_entropy = max_entropy_found > 5.5
    return is_high_entropy, max_entropy_found

def check_loop_xor_signal():
    """Tín hiệu 2: Quét toàn bộ hàm tìm pattern Loop + XOR thao tác trên byte"""
    fm = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()
    detected_funcs = []
    
    for func in fm.getFunctions(True):
        has_loop_xor = False
        for ins in listing.getInstructions(func.getBody(), True):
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
                break
        if has_loop_xor:
            detected_funcs.append(func.getName())
            
    return len(detected_funcs) > 0, detected_funcs

def main():
    print("\n" + "=" * 65)
    print(f"[*] CÔNG CỤ PHÁT HIỆN LÀM RỐI CHUỖI (STRING ENCRYPTION DETECTOR)")
    print(f"[*] Mục tiêu: {currentProgram.getName()}")
    print("=" * 65)
    
    # 1. Chạy 2 tín hiệu
    sig1_flag, peak_entropy = check_entropy_signal()
    sig2_flag, xor_funcs = check_loop_xor_signal()
    
    print(f"[1] Tín hiệu Entropy dữ liệu : {'DƯƠNG TÍNH' if sig1_flag else 'ÂM TÍNH'} (Max 64B: {peak_entropy:.4f})")
    print(f"[2] Tín hiệu Hành vi Loop-XOR: {'DƯƠNG TÍNH' if sig2_flag else 'ÂM TÍNH'} ({len(xor_funcs)} hàm: {xor_funcs})")
    print("-" * 65)
    
    # 2. Logic phân loại
    if sig1_flag and sig2_flag:
        verdict = "🚨 PHÁT HIỆN: FILE CÓ SỬ DỤNG STRING ENCRYPTION (Độ tin cậy: CAO)"
    elif sig1_flag and not sig2_flag:
        verdict = "⚠️ CẢNH BÁO: Dữ liệu Entropy cao bất thường nhưng không thấy hàm Loop-XOR"
    elif not sig1_flag and sig2_flag:
        verdict = "⚠️ CẢNH BÁO: Có hàm xử lý XOR dạng vòng lặp nhưng Entropy dữ liệu thấp"
    else:
        verdict = "🟢 KẾT LUẬN: FILE SẠCH (CLEAN) - Không phát hiện làm rối chuỗi"
        
    print(verdict)
    print("=" * 65 + "\n")

main()
