#!/bin/bash
set -e

# Thư mục gốc dự án
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Cấu hình Android NDK r29 (ưu tiên biến môi trường ANDROID_NDK_HOME nếu có)
NDK="${ANDROID_NDK_HOME:-/home/z1p/Android/Sdk/ndk/29.0.14206865}"
CLANG="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang++"

# Plugin O-MVLL và Python Lib
PLUGIN="$BASE_DIR/OMVLL/omvll-ndk.so"
export PYTHONHOME="$BASE_DIR/OMVLL/Python-3.10.7"
export PYTHONPATH="$BASE_DIR/OMVLL/Python-3.10.7/Lib"

SRC_DIR="$BASE_DIR/benchmark_lab/src"
CONFIG_DIR="$BASE_DIR/benchmark_lab/config"
OUT_DIR="$BASE_DIR/benchmark_lab/output"
mkdir -p "$OUT_DIR"

echo "=========================================================="
echo "   BỘ BUILD TỰ ĐỘNG BENCHMARK O-MVLL CHO 3 KỸ THUẬT"
echo "=========================================================="

# 1. BỘ STRING ENCRYPTION
echo "[1/3] Biến dịch bộ String Encryption Benchmark..."
$CLANG -O2 -shared -fPIC "$SRC_DIR/benchmark_string.cpp" \
  -o "$OUT_DIR/libbench_string_clean.so"

export OMVLL_CONFIG="$CONFIG_DIR/config_string.py"
$CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/benchmark_string.cpp" \
  -o "$OUT_DIR/libbench_string_obf.so"

# 2. BỘ MBA (ARITHMETIC)
echo "[2/3] Biến dịch bộ MBA (Arithmetic) Benchmark..."
$CLANG -O2 -shared -fPIC "$SRC_DIR/benchmark_mba.cpp" \
  -o "$OUT_DIR/libbench_mba_clean.so"

export OMVLL_CONFIG="$CONFIG_DIR/config_mba.py"
$CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/benchmark_mba.cpp" \
  -o "$OUT_DIR/libbench_mba_obf.so"

# 3. BỘ CONTROL FLOW FLATTENING (CFF)
echo "[3/3] Biến dịch bộ Control Flow Flattening (CFF) Benchmark..."
$CLANG -O2 -shared -fPIC "$SRC_DIR/benchmark_cff.cpp" \
  -o "$OUT_DIR/libbench_cff_clean.so"

export OMVLL_CONFIG="$CONFIG_DIR/config_cff.py"
$CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/benchmark_cff.cpp" \
  -o "$OUT_DIR/libbench_cff_obf.so"

echo "=========================================================="
echo " BUILD THÀNH CÔNG TOÀN BỘ 6 BẢN .SO!"
echo " Danh sách file tại $OUT_DIR:"
ls -lh "$OUT_DIR"/libbench_*.so
echo "=========================================================="
