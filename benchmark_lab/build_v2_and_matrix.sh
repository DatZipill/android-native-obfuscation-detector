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
OUT_V2="$BASE_DIR/benchmark_lab/output_v2_blind"
OUT_MATRIX="$BASE_DIR/benchmark_lab/output_matrix"
mkdir -p "$OUT_V2" "$OUT_MATRIX"

echo "=========================================================="
echo "   [1/2] BUILD TẬP KIỂM THỬ ĐỘC LẬP VÒNG 2 (BLIND V2, -O2)"
echo "=========================================================="

# Tap sach thuc te (crypto/codec/FSM parser)
$CLANG -O2 -shared -fPIC "$SRC_DIR/v2_clean_real.cpp" \
  -o "$OUT_V2/libv2_clean_real.so"

# String Encryption (-O2)
$CLANG -O2 -shared -fPIC "$SRC_DIR/v2_string.cpp" \
  -o "$OUT_V2/libv2_string_clean.so"
OMVLL_CONFIG="$CONFIG_DIR/config_string.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_string.cpp" \
  -o "$OUT_V2/libv2_string_obf.so"

# MBA (-O2, ArithmeticOpt(3))
$CLANG -O2 -shared -fPIC "$SRC_DIR/v2_mba.cpp" \
  -o "$OUT_V2/libv2_mba_clean.so"
OMVLL_CONFIG="$CONFIG_DIR/config_mba.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_mba.cpp" \
  -o "$OUT_V2/libv2_mba_obf.so"

# CFF (-O2)
$CLANG -O2 -shared -fPIC "$SRC_DIR/v2_cff.cpp" \
  -o "$OUT_V2/libv2_cff_clean.so"
OMVLL_CONFIG="$CONFIG_DIR/config_cff.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_cff.cpp" \
  -o "$OUT_V2/libv2_cff_obf.so"

# Combined 3 passes (-O2)
OMVLL_CONFIG="$CONFIG_DIR/config_all.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" \
  "$SRC_DIR/v2_string.cpp" "$SRC_DIR/v2_mba.cpp" "$SRC_DIR/v2_cff.cpp" \
  -o "$OUT_V2/libv2_all_obf.so"

echo "=========================================================="
echo "   [2/2] BUILD MA TRẬN ĐA CẤU HÌNH (-O0/-O1/-O3 & Opt 1/2)"
echo "=========================================================="

for OPT in O0 O1 O3; do
  $CLANG -"$OPT" -shared -fPIC "$SRC_DIR/v2_clean_real.cpp" \
    -o "$OUT_MATRIX/libmx_clean_${OPT}.so"

  OMVLL_CONFIG="$CONFIG_DIR/config_string.py" \
    $CLANG -"$OPT" -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_string.cpp" \
    -o "$OUT_MATRIX/libmx_str_obf_${OPT}.so"

  OMVLL_CONFIG="$CONFIG_DIR/config_mba.py" \
    $CLANG -"$OPT" -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_mba.cpp" \
    -o "$OUT_MATRIX/libmx_mba_obf_${OPT}.so"

  OMVLL_CONFIG="$CONFIG_DIR/config_cff.py" \
    $CLANG -"$OPT" -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_cff.cpp" \
    -o "$OUT_MATRIX/libmx_cff_obf_${OPT}.so"
done

# Do nhay voi ArithmeticOpt(1) va ArithmeticOpt(2) tai -O2
OMVLL_CONFIG="$CONFIG_DIR/config_mba_opt1.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_mba.cpp" \
  -o "$OUT_MATRIX/libmx_mba_opt1_O2.so"

OMVLL_CONFIG="$CONFIG_DIR/config_mba_opt2.py" \
  $CLANG -O2 -shared -fPIC -fpass-plugin="$PLUGIN" "$SRC_DIR/v2_mba.cpp" \
  -o "$OUT_MATRIX/libmx_mba_opt2_O2.so"

echo "Hoàn tất build V2 ($(ls "$OUT_V2"/*.so | wc -l) files) & Matrix ($(ls "$OUT_MATRIX"/*.so | wc -l) files)."
