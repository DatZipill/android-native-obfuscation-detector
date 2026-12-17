#!/usr/bin/env python3
"""
apk_extractor.py - Tìm và trích xuất các file .so thuộc ABI mục tiêu (mặc định arm64-v8a)
từ file .apk hoặc thư mục Android project đã build sẵn.
"""

import fnmatch
import os
import shutil
import sys
import zipfile

# Danh sách thư viện bên thứ 3 / runtime phổ biến để lọc tránh False Positive hàng loạt
THIRD_PARTY_WHITELIST = {
    "libc++_shared.so",
    "libssl.so",
    "libcrypto.so",
    "libjsc.so",
    "libhermes.so",
    "libconscrypt_jni.so",
    "libflutter.so",
    "libfbjni.so",
    "libreactnativejni.so",
    "libunity.so",
}

MAX_EXTRACT_BYTES = 150 * 1024 * 1024  # Bảo vệ chống Zip Bomb (150 MB / file .so)


def extract_so_from_apk(
    apk_path: str,
    out_dir: str,
    abi: str = "arm64-v8a",
    use_whitelist: bool = True,
) -> dict:
    """
    Trích toàn bộ .so thuộc ABI chỉ định từ file APK.

    Trả về dict gồm:
      - so_files: danh sách đường dẫn .so đã trích xuất
      - skipped: danh sách tên .so bị bỏ qua do nằm trong whitelist
      - has_abi_dir: True nếu APK có chứa thư mục lib/<abi>/
    """
    os.makedirs(out_dir, exist_ok=True)
    prefix = f"lib/{abi}/"
    so_files = []
    skipped = []
    has_abi_dir = False

    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if not info.filename.startswith(prefix):
                continue
            has_abi_dir = True
            if not info.filename.endswith(".so"):
                continue

            base = os.path.basename(info.filename)
            if not base:
                continue
            if use_whitelist and base in THIRD_PARTY_WHITELIST:
                skipped.append(base)
                continue
            if info.file_size > MAX_EXTRACT_BYTES:
                raise ValueError(f"File {base} vượt quá giới hạn giải nén cho phép ({MAX_EXTRACT_BYTES} bytes).")

            dest = os.path.join(out_dir, base)
            with zf.open(info, "r") as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)
            so_files.append(dest)

    return {"so_files": sorted(so_files), "skipped": sorted(set(skipped)), "has_abi_dir": has_abi_dir}


def find_so_in_project(
    project_dir: str,
    abi: str = "arm64-v8a",
    use_whitelist: bool = True,
) -> dict:
    """
    Tìm các file .so đã build sẵn trong thư mục Android project:
    - .../merged_native_libs/*/out/lib/<abi>/*.so
    - .../jniLibs/<abi>/*.so
    """
    if not os.path.isdir(project_dir):
        raise ValueError(f"Thư mục project không tồn tại: {project_dir}")

    so_files = []
    skipped = []
    seen_names = set()
    prune_dirs = {".git", ".gradle", ".idea", "node_modules", ".cxx", "tmp"}

    target_suffix_1 = os.path.join("out", "lib", abi)
    target_suffix_2 = os.path.join("jniLibs", abi)

    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in prune_dirs]
        norm_root = os.path.normpath(root)
        is_merged = "merged_native_libs" in norm_root.split(os.sep) and norm_root.endswith(target_suffix_1)
        is_jnilibs = norm_root.endswith(target_suffix_2)
        if not (is_merged or is_jnilibs):
            continue

        for fname in sorted(files):
            if not fnmatch.fnmatch(fname, "*.so"):
                continue
            if use_whitelist and fname in THIRD_PARTY_WHITELIST:
                skipped.append(fname)
                continue
            if fname in seen_names:
                continue
            seen_names.add(fname)
            so_files.append(os.path.join(root, fname))

    return {"so_files": so_files, "skipped": sorted(set(skipped)), "has_abi_dir": len(so_files) + len(skipped) > 0}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Cách dùng: python3 apk_extractor.py <file.apk | thu_muc_project> [out_dir]")
        sys.exit(1)

    target = sys.argv[1]
    if target.endswith(".apk"):
        out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/apk_extracted_so"
        res = extract_so_from_apk(target, out)
    else:
        res = find_so_in_project(target)

    print("Found .so:", res["so_files"])
    print("Skipped (whitelist):", res["skipped"])
