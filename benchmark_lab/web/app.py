"""
app.py - Web Server (aiohttp + Jinja2) cho Bộ 3 Detector Obfuscation.

Chạy local để demo hoặc deploy phía sau Nginx trên Ubuntu Server:
    python3 benchmark_lab/web/app.py
"""

import asyncio
import errno
import os
import sys

from aiohttp import web
from jinja2 import Environment, FileSystemLoader, select_autoescape

from scanner import run_z3_verification, scan_elf_bytes

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
BENCHMARK_OUTPUT_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "output"))
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # Giới hạn 20 MB cho file .so upload

jinja_env = Environment(
    loader=FileSystemLoader(TEMPLATES_DIR),
    autoescape=select_autoescape(["html", "xml"]),
)


def list_benchmark_files() -> list:
    """Liệt kê danh sách các file .so mẫu trong benchmark_lab/output/."""
    if not os.path.isdir(BENCHMARK_OUTPUT_DIR):
        return []
    files = []
    for name in sorted(os.listdir(BENCHMARK_OUTPUT_DIR)):
        if name.endswith(".so"):
            full_path = os.path.join(BENCHMARK_OUTPUT_DIR, name)
            if os.path.isfile(full_path):
                files.append({
                    "name": name,
                    "size": os.path.getsize(full_path),
                })
    return files


async def handle_index(request: web.Request) -> web.Response:
    """Render trang dashboard chính."""
    tpl = jinja_env.get_template("index.html")
    html = tpl.render(benchmarks=list_benchmark_files())
    return web.Response(text=html, content_type="text/html")


async def handle_benchmarks(request: web.Request) -> web.Response:
    """Trả danh sách file benchmark .so có sẵn."""
    return web.json_response({"files": list_benchmark_files()})


async def handle_scan(request: web.Request) -> web.Response:
    """Quét 1 file .so (từ preset có sẵn hoặc file upload)."""
    try:
        if request.content_type == "application/json":
            body = await request.json()
            preset = os.path.basename(body.get("preset", ""))
            valid_names = {f["name"] for f in list_benchmark_files()}
            if preset not in valid_names:
                return web.json_response({"error": "File benchmark không hợp lệ."}, status=400)
            target_path = os.path.join(BENCHMARK_OUTPUT_DIR, preset)
            with open(target_path, "rb") as f:
                raw_bytes = f.read()
            filename = preset
        else:
            reader = await request.multipart()
            field = await reader.next()
            if field is None or field.name != "file":
                return web.json_response({"error": "Thiếu trường 'file' trong form upload."}, status=400)
            filename = os.path.basename(field.filename or "uploaded.so")
            chunks = []
            total = 0
            while True:
                chunk = await field.read_chunk(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    return web.json_response({"error": "File vượt quá giới hạn 20 MB."}, status=413)
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)

        result = await asyncio.to_thread(scan_elf_bytes, raw_bytes, filename)
        return web.json_response(result)

    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    except Exception as exc:
        return web.json_response({"error": f"Lỗi khi phân tích: {exc}"}, status=500)


async def handle_verify_z3(request: web.Request) -> web.Response:
    """Chạy kiểm chứng Z3 trên bộ MBA O-MVLL (Tuần 6)."""
    try:
        res = await asyncio.to_thread(run_z3_verification)
        return web.json_response(res)
    except Exception as exc:
        return web.json_response({"error": f"Lỗi khi chạy Z3: {exc}"}, status=500)


async def handle_health(request: web.Request) -> web.Response:
    return web.json_response({"status": "ok"})


def create_app() -> web.Application:
    app = web.Application(client_max_size=MAX_UPLOAD_BYTES + 1024 * 1024)
    app.router.add_get("/", handle_index)
    app.router.add_get("/api/benchmarks", handle_benchmarks)
    app.router.add_post("/api/scan", handle_scan)
    app.router.add_post("/api/verify-z3", handle_verify_z3)
    app.router.add_get("/api/health", handle_health)
    return app


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    print(f"[*] Khởi chạy O-MVLL Detector Web UI tại http://{host}:{port}")
    try:
        web.run_app(create_app(), host=host, port=port, print=None, reuse_address=True)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print(f"[!] Lỗi: Cổng {port} đang có tiến trình khác sử dụng.")
            print(f"[*] Chạy lại với cổng khác, ví dụ: PORT=8888 python3 benchmark_lab/web/app.py")
            sys.exit(1)
        raise
