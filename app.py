"""Local, simulation-only WSGI surface for ActionGate."""
import json
import logging
import os
from pathlib import Path
from wsgiref.simple_server import make_server


ROOT = Path(__file__).resolve().parent / "static"
ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
}
LOG = logging.getLogger("actiongate")


def application(environ, start_response):
    status = "200 OK"
    mime = "application/json"
    extra = []
    try:
        path = environ.get("PATH_INFO", "")
        if environ.get("REQUEST_METHOD") != "GET":
            status = "405 Method Not Allowed"
            extra = [("Allow", "GET")]
            data = b'{"error":"method"}'
        elif environ.get("CONTENT_LENGTH", "") not in ("", "0") or environ.get("HTTP_TRANSFER_ENCODING"):
            status = "400 Bad Request"
            data = b'{"error":"invalid_input"}'
        elif path == "/healthz":
            data = json.dumps({"ok": True, "mode": "simulation"}, separators=(",", ":")).encode()
        elif path in ASSETS:
            name, mime = ASSETS[path]
            data = (ROOT / name).read_bytes()
        else:
            status = "404 Not Found"
            data = b'{"error":"route"}'
    except Exception:
        LOG.exception("Unable to complete request")
        status = "500 Internal Server Error"
        mime = "application/json"
        data = b'{"error":"internal"}'
    headers = [
        ("Content-Type", mime + "; charset=utf-8"),
        ("Content-Length", str(len(data))),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
    ]
    start_response(status, headers + extra)
    return [data]


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    with make_server("127.0.0.1", port, application) as server:
        print(f"ActionGate  http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
