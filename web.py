from __future__ import annotations

import json
import subprocess
import sys
import threading
import webbrowser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DOCS_DIR = BASE_DIR / "docs"
HOST = "127.0.0.1"
PORT = 8000

_refresh_lock = threading.Lock()


class FantasyWebHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DOCS_DIR), **kwargs)

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json(200, {"ok": True, "live_refresh": True})
            return
        if self.path.startswith("/data.json") or self.path.startswith("/data.js"):
            # Evitar cache del navegador para ver siempre los datos mas recientes
            self.path = self.path.split("?", 1)[0]
        super().do_GET()

    def end_headers(self) -> None:
        if self.path.endswith((".json", ".js", ".html")) or self.path == "/":
            self.send_header("Cache-Control", "no-store, must-revalidate")
        super().end_headers()

    def do_POST(self) -> None:
        if self.path != "/api/refresh":
            self._send_json(404, {"ok": False, "error": "Ruta no encontrada"})
            return

        if not _refresh_lock.acquire(blocking=False):
            self._send_json(
                409, {"ok": False, "error": "Ya hay una actualización en curso."}
            )
            return

        try:
            proc = subprocess.run(
                [sys.executable, str(BASE_DIR / "main.py"), "--no-email"],
                cwd=str(BASE_DIR),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            if proc.returncode != 0:
                self._send_json(
                    500,
                    {
                        "ok": False,
                        "error": (proc.stderr or proc.stdout or "Error al ejecutar main.py")[-600:],
                    },
                )
                return

            data_path = DOCS_DIR / "data.json"
            data = json.loads(data_path.read_text(encoding="utf-8"))
            self._send_json(200, {"ok": True, "data": data})
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": str(exc)})
        finally:
            _refresh_lock.release()

    def log_message(self, format: str, *args) -> None:
        print(f"[WEB] {self.address_string()} - {format % args}", flush=True)


def main() -> int:
    if not (DOCS_DIR / "data.json").exists():
        print("[WEB] Generando datos iniciales (python main.py --no-email)...", flush=True)
        subprocess.run(
            [sys.executable, str(BASE_DIR / "main.py"), "--no-email"],
            cwd=str(BASE_DIR),
            check=True,
        )

    url = f"http://{HOST}:{PORT}/"
    server = ThreadingHTTPServer((HOST, PORT), FantasyWebHandler)
    print(f"[WEB] Dashboard LaLiga Fantasy activo en: {url}", flush=True)
    print("[WEB] Pulsa Ctrl+C para detener el servidor.", flush=True)

    if "--no-browser" not in sys.argv:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[WEB] Servidor detenido.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
