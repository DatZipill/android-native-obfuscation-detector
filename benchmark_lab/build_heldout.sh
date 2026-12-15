#!/bin/bash
set -e

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NDK="${ANDROID_NDK_HOME:-/home/z1p/Android/Sdk/ndk/29.0.14206865}"
CLANG="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang++"

PLUGIN="$BASE_DIR/OMVLL/omvll-ndk.so"
export PYTHONHOME="$BASE_DIR/OMVLL/Python-3.10.7"
export PYTHONPATH="$BASE_DIR/OMVLL/Python-3.10.7/Lib"

SRC_DIR="$BASE_DIR/benchmark_lab/src"
CONFIG_DIR="$BASE_DIR/benchmark_lab/config"
OUT_DIR="$BASE_DIR/benchmark_lab/output_heldout"
mkdir -p "$OUT_DIR"

echo "=========================================================="
echo "   BUILD TẬP KIỂM THỬ ĐỘC LẬP (HELD-OUT BENCHMARK)"
echo "=========================================================="

# 1. Held-out String Encryption
$CLANG -O2 -shared -fPIC "$SRC_DIR/heldout_string.cpp" \
  -o "$OUT_DIR/libheldout_string_clean.so"
OMVLL_CONFIG="$CONFIG_DIR/config_string.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/heldout_string.cpp" \
  -o "$OUT_DIR/libheldout_string_obf.so"

# 2. Held-out MBA
$CLANG -O2 -shared -fPIC "$SRC_DIR/heldout_mba.cpp" \
  -o "$OUT_DIR/libheldout_mba_clean.so"
OMVLL_CONFIG="$CONFIG_DIR/config_mba.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/heldout_mba.cpp" \
  -o "$OUT_DIR/libheldout_mba_obf.so"

# 3. Held-out CFF
$CLANG -O2 -shared -fPIC "$SRC_DIR/heldout_cff.cpp" \
  -o "$OUT_DIR/libheldout_cff_clean.so"
OMVLL_CONFIG="$CONFIG_DIR/config_cff.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/heldout_cff.cpp" \
  -o "$OUT_DIR/libheldout_cff_obf.so"

# 4. Held-out Hard Clean (Adversarial Clean stress-test)
$CLANG -O2 -shared -fPIC "$SRC_DIR/heldout_hard_clean.cpp" \
  -o "$OUT_DIR/libheldout_hard_clean.so"

# 5. Held-out Combined (All 3 O-MVLL passes together)
OMVLL_CONFIG="$CONFIG_DIR/config_all.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" \
  "$SRC_DIR/heldout_string.cpp" "$SRC_DIR/heldout_mba.cpp" "$SRC_DIR/heldout_cff.cpp" \
  -o "$OUT_DIR/libheldout_all_obf.so"

echo "Build hoàn tất:"
ls -lh "$OUT_DIR"/libheldout_*.so
