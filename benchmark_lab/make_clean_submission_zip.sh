#!/bin/bash
set -e

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARENT_DIR="$(dirname "$BASE_DIR")"
REPO_NAME="$(basename "$BASE_DIR")"
OUT_ZIP="${1:-$PARENT_DIR/${REPO_NAME}_clean_submission.zip}"

echo "[*] Đóng gói bản nộp sạch tại: $OUT_ZIP"
rm -f "$OUT_ZIP"

(
  cd "$PARENT_DIR"
  zip -r "$OUT_ZIP" "$REPO_NAME" \
    -x "${REPO_NAME}/.git/*" \
    -x "${REPO_NAME}/OMVLL/*" \
    -x "${REPO_NAME}/omvll-logs/*" \
    -x "${REPO_NAME}/omvll-tmp/*" \
    -x "${REPO_NAME}/benchmark_lab/GhidraProject/*" \
    -x "${REPO_NAME}/benchmark_lab/reports/scan_*.json" \
    -x "${REPO_NAME}/.pytest_cache/*" \
    -x "*/__pycache__/*" \
    -x "*.pyc" \
    -x "${REPO_NAME}/Slide/hust_powerpoint_template_part01.pptx"
)

ls -lh "$OUT_ZIP"
