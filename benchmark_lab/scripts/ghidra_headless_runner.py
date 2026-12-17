#!/usr/bin/env python3
"""
ghidra_headless_runner.py - Chạy run_all_detectors.py trên 1 file .so qua Ghidra / PyGhidra Headless.

Cấu hình qua biến môi trường:
    export GHIDRA_HEADLESS_PATH=/path/to/ghidra/support/analyzeHeadless
    # Tùy chọn (nếu chạy PyGhidra trong venv riêng):
    export GHIDRA_INSTALL_DIR=/path/to/ghidra
    export PYGHIDRA_PYTHON=/path/to/venv/bin/python
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))


def resolve_ghidra_headless() -> str:
    """Tìm đường dẫn analyzeHeadless hoặc pyghidraRun từ biến môi trường / PATH."""
    for var in ("GHIDRA_HEADLESS_PATH",):
        env_path = os.environ.get(var, "").strip()
        if env_path:
            return env_path

    install_dir = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
    if install_dir:
        for rel in ("support/pyghidraRun", "support/analyzeHeadless"):
            cand = os.path.join(install_dir, rel)
            if os.path.isfile(cand):
                return cand

    for exe in ("pyghidraRun", "analyzeHeadless"):
        found = shutil.which(exe)
        if found:
            return found
    return ""


def _resolve_install_dir(ghidra_bin: str) -> str:
    """Suy ra thư mục cài đặt Ghidra gốc từ binary trong support/."""
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
    if env_dir and os.path.isdir(env_dir):
        return env_dir
    if ghidra_bin:
        parent = os.path.dirname(os.path.abspath(ghidra_bin))
        if os.path.basename(parent) == "support":
            return os.path.dirname(parent)
    return ""


def _build_command(ghidra_bin: str, proj_dir: str, so_path: str, out_json: str, analysis_timeout: int) -> list:
    """Ưu tiên chạy qua PyGhidra Headless vì run_all_detectors.py dùng Python 3 + JPype."""
    common_args = [
        proj_dir,
        "TempProject",
        "-import",
        so_path,
        "-analysisTimeoutPerFile",
        str(analysis_timeout),
        "-scriptPath",
        SCRIPTS_DIR,
        "-postScript",
        "run_all_detectors.py",
        out_json,
        "-deleteProject",
    ]
    install_dir = _resolve_install_dir(ghidra_bin)
    py_exe = os.environ.get("PYGHIDRA_PYTHON", "").strip()

    if py_exe and os.path.isfile(py_exe) and install_dir:
        return [
            py_exe,
            "-m",
            "pyghidra.ghidra_launch",
            "--install-dir",
            install_dir,
            "ghidra.app.util.headless.AnalyzeHeadless",
        ] + common_args

    if os.path.basename(ghidra_bin) == "pyghidraRun":
        return [ghidra_bin, "-H"] + common_args

    # Nếu GHIDRA_HEADLESS_PATH trỏ tới analyzeHeadless nhưng cùng thư mục có pyghidraRun,
    # kiểm tra xem Python hiện tại có import được pyghidra không để chạy chuẩn Python 3.
    if install_dir:
        pyghidra_run = os.path.join(install_dir, "support", "pyghidraRun")
        if os.path.isfile(pyghidra_run):
            return [pyghidra_run, "-H"] + common_args

    return [ghidra_bin] + common_args


def _prepare_env(proj_dir: str) -> dict:
    """Chuẩn bị biến môi trường; fallback HOME/XDG_CONFIG_HOME nếu ~/.config không ghi được."""
    env = os.environ.copy()
    cfg_dir = env.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    ghidra_cfg = os.path.join(cfg_dir, "ghidra")
    probe_dir = ghidra_cfg if os.path.exists(ghidra_cfg) else cfg_dir
    if not os.access(probe_dir, os.W_OK):
        tmp_home = os.path.join(proj_dir, "ghidra_home")
        tmp_cfg = os.path.join(tmp_home, ".config")
        os.makedirs(tmp_cfg, exist_ok=True)
        env["HOME"] = tmp_home
        env["XDG_CONFIG_HOME"] = tmp_cfg
    return env


def run_detectors_headless(so_path: str, timeout: int = 300) -> dict:
    """Chạy run_all_detectors.py trên 1 file .so bằng Ghidra ở chế độ headless."""
    if not os.path.isfile(so_path) or os.path.getsize(so_path) == 0:
        return {"error": "File .so không tồn tại hoặc bị rỗng.", "file": so_path}

    ghidra_bin = resolve_ghidra_headless()
    if not ghidra_bin or not os.path.isfile(ghidra_bin):
        return {
            "error": (
                "Chưa cấu hình GHIDRA_HEADLESS_PATH / GHIDRA_INSTALL_DIR hoặc không tìm thấy "
                "analyzeHeadless/pyghidraRun."
            ),
            "file": so_path,
        }

    with tempfile.TemporaryDirectory() as proj_dir:
        out_json = os.path.join(proj_dir, "result.json")
        analysis_timeout = max(30, timeout - 30)
        cmd = _build_command(ghidra_bin, proj_dir, so_path, out_json, analysis_timeout)
        env = _prepare_env(proj_dir)

        t0 = time.time()
        try:
            subprocess.run(cmd, check=True, capture_output=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return {"error": f"Ghidra headless timeout sau {timeout}s", "file": so_path}
        except subprocess.CalledProcessError as exc:
            err = exc.stderr.decode(errors="replace") if exc.stderr else str(exc)
            return {"error": f"Ghidra headless lỗi: {err[-600:]}", "file": so_path}
        except OSError as exc:
            return {"error": f"Không thể thực thi Ghidra headless: {exc}", "file": so_path}
        wall_ms = round((time.time() - t0) * 1000, 1)

        if not os.path.exists(out_json):
            return {"error": "Ghidra chạy xong nhưng không sinh ra file kết quả JSON.", "file": so_path}

        with open(out_json, encoding="utf-8") as f:
            data = json.load(f)
        data["headless_time_ms"] = wall_ms
        return data


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(
            "Cách dùng: GHIDRA_INSTALL_DIR=... PYGHIDRA_PYTHON=... "
            "python3 ghidra_headless_runner.py <file.so>"
        )
        sys.exit(1)
    result = run_detectors_headless(sys.argv[1])
    print(json.dumps(result, indent=2, ensure_ascii=False))
