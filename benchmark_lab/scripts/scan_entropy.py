# scan_entropy.py - Ghidra PyGhidra Script
# Tính Shannon Entropy cho các phân vùng dữ liệu (.rodata, .data, v.v.)
import math
from collections import Counter
import jpype.types as J

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total_len = len(data)
    counts = Counter(data)
    return -sum((c / total_len) * math.log2(c / total_len) for c in counts.values())

def run_analysis():
    print("\n" + "=" * 65)
    print(f"[*] PHÂN TÍCH SHANNON ENTROPY: {currentProgram.getName()}")
    print("=" * 65)

    mem = currentProgram.getMemory()
    blocks = mem.getBlocks()

    # Các phân vùng dữ liệu cần soi
    target_sections = [".rodata", ".data", ".data.rel.ro"]

    print(f"{'Phân vùng':<12} | {'Kích thước':<10} | {'Entropy TB':<12} | {'Max Entropy (64B)':<18}")
    print("-" * 65)

    for block in blocks:
        block_name = block.getName()
        if block_name not in target_sections:
            continue

        size = block.getSize()
        if size == 0:
            continue

        # Đọc dữ liệu byte từ Ghidra Java memory sang Python bytes
        buf = J.JByte[size]
        block.getBytes(block.getStart(), buf)
        raw_bytes = bytes([x & 0xFF for x in buf])

        # 1. Tính Entropy toàn bộ phân vùng
        overall_entropy = calculate_entropy(raw_bytes)

        # 2. Cửa sổ trượt (Sliding Window) 64 byte tìm đoạn có entropy cao nhất
        window_size = 64
        max_window_entropy = 0.0

        if len(raw_bytes) >= window_size:
            for i in range(0, len(raw_bytes) - window_size + 1, 16):
                chunk = raw_bytes[i : i + window_size]
                chunk_ent = calculate_entropy(chunk)
                if chunk_ent > max_window_entropy:
                    max_window_entropy = chunk_ent
        else:
            max_window_entropy = overall_entropy

        print(f"{block_name:<12} | {size:<10} | {overall_entropy:<12.4f} | {max_window_entropy:<18.4f}")

    print("=" * 65 + "\n")

run_analysis()
