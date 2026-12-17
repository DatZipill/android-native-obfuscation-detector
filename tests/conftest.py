import os
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WEB_DIR = os.path.join(ROOT_DIR, "benchmark_lab", "web")
SCRIPTS_DIR = os.path.join(ROOT_DIR, "benchmark_lab", "scripts")

for _p in (WEB_DIR, SCRIPTS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)
