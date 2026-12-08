"""Single-command launcher for IntraSocial REST API and Streamlit UI."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from intrasocial.api import detect_lan_ip
from intrasocial.config import get_settings


def _ensure_streamlit_credentials() -> None:
    """Create minimal Streamlit credentials if absent to skip interactive onboarding."""
    creds_dir = Path.home() / ".streamlit"
    creds_file = creds_dir / "credentials.toml"
    if not creds_file.exists():
        creds_dir.mkdir(parents=True, exist_ok=True)
        creds_file.write_text('[general]\nemail = ""\n', encoding="utf-8")


def _wait_for_api(url: str, timeout_seconds: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/v1/health", timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.35)
    return False


def main() -> int:
    _ensure_streamlit_credentials()
    settings = get_settings()
    lan_ip = detect_lan_ip()
    local_api_url = f"http://127.0.0.1:{settings.api_port}"

    env = os.environ.copy()
    env["INTRASOCIAL_API_URL"] = local_api_url
    env["INTRASOCIAL_API_PORT"] = str(settings.api_port)
    env["STREAMLIT_SERVER_HEADLESS"] = "true"
    env["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] = "false"

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "intrasocial.api:app",
        "--host",
        settings.api_host,
        "--port",
        str(settings.api_port),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        "intrasocial/app.py",
        "--server.address",
        settings.ui_host,
        "--server.port",
        str(settings.ui_port),
        "--server.headless",
        "true",
    ]

    print(f"Starting IntraSocial services (API port {settings.api_port}, UI port {settings.ui_port})...")
    api_proc = subprocess.Popen(api_cmd, env=env)
    if not _wait_for_api(local_api_url):
        print(f"Error: FastAPI backend failed to become ready on port {settings.api_port}.")
        api_proc.terminate()
        return 1

    ui_proc = subprocess.Popen(ui_cmd, env=env)

    print("")
    print("IntraSocial is running:")
    print(f"  Local Web UI   : http://127.0.0.1:{settings.ui_port}")
    print(f"  LAN Web UI     : http://{lan_ip}:{settings.ui_port}")
    print(f"  LAN REST API   : http://{lan_ip}:{settings.api_port}/api/v1")
    print(f"  API Docs       : http://127.0.0.1:{settings.api_port}/docs")
    print("Press Ctrl+C to stop both services.")
    print("")

    def _shutdown(_signum=None, _frame=None) -> None:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()
        for proc in (ui_proc, api_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            if api_proc.poll() is not None:
                print("FastAPI process exited unexpectedly.")
                _shutdown()
                return api_proc.returncode or 1
            if ui_proc.poll() is not None:
                print("Streamlit process exited.")
                _shutdown()
                return ui_proc.returncode or 0
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nShutting down IntraSocial...")
        _shutdown()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
