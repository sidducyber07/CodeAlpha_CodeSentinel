"""Server entrypoint for TaskVault v1.1 (Post-Audit)."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
from pathlib import Path

from remediated_app.config import DEFAULT_DB_PATH, HOST, PORT, UPLOAD_DIR
from remediated_app.database import TaskDatabase
from remediated_app.routes import make_handler


def create_server(
    host: str = HOST,
    port: int = PORT,
    db_path: str | Path = DEFAULT_DB_PATH,
    upload_dir: str | Path = UPLOAD_DIR,
) -> ThreadingHTTPServer:
    """Create a configured HTTP server instance for TaskVault v1.1."""
    resolved_upload_dir = Path(upload_dir)
    resolved_upload_dir.mkdir(parents=True, exist_ok=True)
    db = TaskDatabase(db_path)
    handler_cls = make_handler(db, resolved_upload_dir)
    return ThreadingHTTPServer((host, port), handler_cls)


def main() -> None:
    server = create_server()
    print(f"TaskVault v1.1 (Remediated) listening on http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
