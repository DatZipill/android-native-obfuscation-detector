#!/usr/bin/env python3
"""
scan_apk.py - Quét trực tiếp toàn bộ thư viện ARM64 (.so) bên trong file .apk Android.

Cách dùng:
    python3 benchmark_lab/scripts/scan_apk.py /duong/dan/toi/app.apk [--assume-clean]
"""

import argparse
import os
import struct
import sys
import zipfile

WEB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "web"))
if WEB_DIR not in sys.path:
    sys.path.insert(0, WEB_DIR)

import scanner


def has_symtab(data: bytes) -> bool:
    """Kiểm tra file ELF có giữ bảng .symtab hay đã bị strip."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return False
    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return False
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]
    for s in shdrs:
        end = data.find(b"\x00", shstr_off + s[0])
        if end != -1 and data[shstr_off + s[0] : end] == b".symtab":
            return True
    return False


def scan_apk(apk_path: str, assume_clean: bool = False):
    if not os.path.isfile(apk_path):
        print(f"[!] Không tìm thấy file APK: {apk_path}")
        sys.exit(1)

    print("=" * 78)
    print(f"[*] QUÉT THỰC TẾ FILE APK: {os.path.basename(apk_path)}")
    print(f"[*] Đường dẫn: {apk_path}")
    print("=" * 78)

    with zipfile.ZipFile(apk_path, "r") as zf:
        arm64_sos = sorted(
            info.filename for info in zf.infolist()
            if info.filename.startswith("lib/arm64-v8a/") and info.filename.endswith(".so")
        )
        if not arm64_sos:
            print("[!] APK không chứa thư viện native nào trong lib/arm64-v8a/.")
            return

        print(f"[*] Tìm thấy {len(arm64_sos)} file .so ARM64:")
        for so_name in arm64_sos:
            raw = zf.read(so_name)
            stripped = not has_symtab(raw)
            res = scanner.scan_elf_bytes(raw, so_name)
            meta = res["meta"]
            st, mb, cf = res["string"], res["mba"], res["cff"]

            print(f"\n--- {so_name} ({meta['size_bytes']/1024:.1f} KB | {meta['function_count']} hàm | {meta['scan_time_ms']} ms) ---")
            if stripped:
                print("    [i] Lưu ý: File đã bị strip .symtab (chỉ phân tích các hàm export trong .dynsym).")

            loop_cnt = len(st.get("loop_xor_functions", st["functions"]))
            print(
                f"    [1] String Enc : {st['status']:<10} | Max Entropy={st['max_entropy_64b']} | "
                f"Loop-XOR={loop_cnt} hàm | XREF={len(st['functions'])} hàm"
            )
            if st["functions"]:
                sample = [f["function"] for f in st["functions"][:5]]
                print(f"        Mẫu XREF+XOR : {sample}")

            print(f"    [2] MBA        : {mb['status']:<10} | Gắn cờ={len(mb['functions'])}/{meta['function_count']} hàm")
            if mb["functions"]:
                top_mba = sorted(mb["functions"], key=lambda x: x["ratio_pct"], reverse=True)[:5]
                print(
                    "        Top MBA      : "
                    + ", ".join(f"{x['function']} ({x['ratio_pct']}%, {x['total_insns']} insns)" for x in top_mba)
                )

            print(f"    [3] CFF        : {cf['status']:<10} | Gắn cờ={len(cf['functions'])}/{meta['function_count']} hàm")
            if cf["functions"]:
                print(
                    "        Top CFF      : "
                    + ", ".join(f"{x['function']} (back={x['back_edges']}, dom={x['dom_ratio_pct']}%)" for x in cf["functions"][:5])
                )

            if assume_clean and meta["function_count"] > 0:
                n = meta["function_count"]
                fp_str = len(st["functions"])
                fp_mba = len(mb["functions"])
                fp_cff = len(cf["functions"])
                print(
                    f"    [Đánh giá trên APK sạch] Specificity mức hàm: "
                    f"STR={(n-fp_str)/n*100:.2f}% | MBA={(n-fp_mba)/n*100:.2f}% | CFF={(n-fp_cff)/n*100:.2f}%"
                )

    print("\n" + "=" * 78)


def main():
    parser = argparse.ArgumentParser(description="Quét các file .so ARM64 bên trong file .apk Android")
    parser.add_argument("apk", help="Đường dẫn tới file .apk")
    parser.add_argument("--assume-clean", action="store_true", help="Tính tỷ lệ Specificity nếu biết trước APK là mã nguồn sạch")
    args = parser.parse_args()
    scan_apk(args.apk, assume_clean=args.assume_clean)


if __name__ == "__main__":
    main()
