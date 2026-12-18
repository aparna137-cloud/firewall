"""Single-command runner for SentinelWAF backend (FastAPI) and frontend (Vite)."""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIR = ROOT_DIR / "frontend"
DLP_DIR = ROOT_DIR / "services" / "dlp"

_print_lock = threading.Lock()


def _log(prefix: str, message: str) -> None:
    """Thread-safe prefixed log output."""
    with _print_lock:
        print(f"[{prefix}] {message}", flush=True)


def _stream_output(proc: subprocess.Popen[str], prefix: str) -> None:
    """Forward a child process's combined stdout/stderr with a line prefix."""
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            _log(prefix, line.rstrip("\r\n"))
    finally:
        proc.stdout.close()


def _win_kernel32():
    """Return kernel32 configured with 64-bit-safe Job Object handle signatures."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _create_kill_on_close_job() -> int | None:
    """Create a Windows Job Object configured to kill its process tree on close."""
    if os.name != "nt":
        return None

    class _BasicLimitInfo(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class _ExtendedLimitInfo(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimitInfo),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = _win_kernel32()
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None

    info = _ExtendedLimitInfo()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    job_extended_limit_info_class = 9
    if not kernel32.SetInformationJobObject(
        job, job_extended_limit_info_class, ctypes.byref(info), ctypes.sizeof(info)
    ):
        kernel32.CloseHandle(job)
        return None
    return int(job)


def _assign_to_job(job: int | None, proc: subprocess.Popen[str]) -> bool:
    """Assign a Windows child process to a Job Object."""
    if os.name != "nt" or not job:
        return False
    kernel32 = _win_kernel32()
    return bool(kernel32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(int(proc._handle))))


def _close_job(job: int | None, terminate: bool) -> None:
    """Terminate (if requested) and close a Windows Job Object handle."""
    if os.name != "nt" or not job:
        return
    kernel32 = _win_kernel32()
    if terminate:
        kernel32.TerminateJobObject(wintypes.HANDLE(job), 0)
    kernel32.CloseHandle(wintypes.HANDLE(job))


def _terminate_tree(proc: subprocess.Popen[str], name: str, job: int | None) -> None:
    """Terminate a child process and all of its descendants cleanly."""
    if proc.poll() is not None:
        _close_job(job, terminate=True)
        return

    _log("runner", f"Stopping {name} (PID {proc.pid})...")
    if os.name == "nt":
        try:
            proc.send_signal(signal.CTRL_BREAK_EVENT)
            proc.wait(timeout=1.5)
        except Exception:
            pass
        if job:
            _close_job(job, terminate=True)
        elif proc.poll() is None:
            proc.kill()
        if proc.poll() is None:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        return

    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=3)
    except ProcessLookupError:
        pass


def _is_port_open(host: str, port: int) -> bool:
    """Return True if a TCP service is already listening on host:port."""
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


def _wait_for_port(proc: subprocess.Popen[str], host: str, port: int, timeout: float = 45.0) -> bool:
    """Wait until host:port accepts connections or the process exits."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        if _is_port_open(host, port):
            return True
        time.sleep(0.25)
    return _is_port_open(host, port)


def _load_dotenv_into(env: dict[str, str], dotenv_path: Path) -> None:
    """Populate missing env keys from a local .env file without overriding explicit OS variables."""
    if not dotenv_path.is_file():
        return
    try:
        for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and val and not env.get(key):
                env[key] = val
    except OSError:
        pass


def _sanitize_local_env(env: dict[str, str]) -> dict[str, str]:
    """Load root .env and drop Docker-only service hostnames so local SQLite/memory fallback works."""
    cleaned = env.copy()
    _load_dotenv_into(cleaned, ROOT_DIR / ".env")
    cleaned["PYTHONUNBUFFERED"] = "1"
    cleaned.setdefault("SENTINEL_SYSTEM_MONITOR", "1")
    stripped: list[str] = []
    for var, docker_host in (("DATABASE_URL", "postgres"), ("REDIS_URL", "redis")):
        val = cleaned.get(var, "")
        if not val:
            continue
        try:
            if urlparse(val).hostname == docker_host:
                cleaned.pop(var, None)
                stripped.append(var)
        except ValueError:
            pass
    if stripped:
        _log(
            "runner",
            f"Ignoring Docker-only {', '.join(stripped)} from environment; using local SQLite / in-memory fallback.",
        )
    return cleaned


def _ensure_frontend_deps(npm_exe: str) -> None:
    """Install frontend npm dependencies if node_modules is missing."""
    if (FRONTEND_DIR / "node_modules").is_dir():
        return
    _log("runner", "frontend/node_modules not found; running npm install...")
    subprocess.run([npm_exe, "install"], cwd=FRONTEND_DIR, check=True)


def _resolve_dlp_python() -> str:
    """Return the Python executable inside services/dlp/.venv if present, else current Python."""
    candidates = [
        DLP_DIR / ".venv" / "Scripts" / "python.exe",
        DLP_DIR / ".venv" / "bin" / "python",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def _start_process(
    cmd: list[str],
    cwd: Path,
    prefix: str,
    env: dict[str, str],
) -> tuple[subprocess.Popen[str], int | None, threading.Thread]:
    """Start a child process, attach log streaming, and bind it to a Job Object on Windows."""
    kwargs: dict[str, object] = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True

    job = _create_kill_on_close_job()
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        **kwargs,
    )
    if job and not _assign_to_job(job, proc):
        _close_job(job, terminate=False)
        job = None

    thread = threading.Thread(target=_stream_output, args=(proc, prefix), daemon=True)
    thread.start()
    return proc, job, thread


def parse_args() -> argparse.Namespace:
    """Parse runner CLI options."""
    parser = argparse.ArgumentParser(
        description="Run the SentinelWAF FastAPI backend and React Vite frontend together."
    )
    parser.add_argument(
        "--no-reload",
        action="store_true",
        help="Disable uvicorn auto-reload for the backend.",
    )
    return parser.parse_args()


def main() -> int:
    """Start backend and frontend processes and manage their lifecycle."""
    args = parse_args()

    npm_exe = shutil.which("npm")
    if npm_exe is None:
        _log("runner", "Error: 'npm' was not found on PATH. Install Node.js to run the frontend.")
        return 1

    _ensure_frontend_deps(npm_exe)

    if _is_port_open("127.0.0.1", 8000):
        _log("runner", "Error: Port 8000 is already in use. Stop any existing backend or Docker container (docker compose down) first.")
        return 1

    backend_cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"]
    if not args.no_reload:
        backend_cmd.append("--reload")

    frontend_cmd = [npm_exe, "run", "dev"]

    backend_env = _sanitize_local_env(os.environ)
    backend_env.setdefault("DLP_SERVICE_URL", "http://127.0.0.1:8001")
    frontend_env = os.environ.copy()

    dlp_env = _sanitize_local_env(os.environ)
    _load_dotenv_into(dlp_env, DLP_DIR / ".env")
    if not dlp_env.get("ZPLUS_SECRET_KEY") or "replace-with-a-long-random-secret" in dlp_env.get("ZPLUS_SECRET_KEY", ""):
        dlp_env["ZPLUS_SECRET_KEY"] = "sentinelwaf-dlp-sidecar-dev-secret-key-2026-change-in-prod"
    dlp_env.setdefault("ZPLUS_DATABASE_URL", "sqlite:///./zplus_dlp.db")
    if backend_env.get("DLP_BRIDGE_EMAIL"):
        dlp_env.setdefault("ZPLUS_BRIDGE_EMAIL", backend_env["DLP_BRIDGE_EMAIL"])
    if backend_env.get("DLP_BRIDGE_PASSWORD"):
        dlp_env.setdefault("ZPLUS_BRIDGE_PASSWORD", backend_env["DLP_BRIDGE_PASSWORD"])

    processes: list[tuple[str, subprocess.Popen[str], int | None, threading.Thread]] = []

    def handle_signal(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_signal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, handle_signal)

    try:
        _log("runner", "Starting SentinelWAF Backend (http://127.0.0.1:8000)...")
        backend_proc, backend_job, backend_thread = _start_process(backend_cmd, BACKEND_DIR, "backend", backend_env)
        processes.append(("backend", backend_proc, backend_job, backend_thread))
        if not _wait_for_port(backend_proc, "127.0.0.1", 8000):
            _log("runner", "Error: Backend did not become ready on http://127.0.0.1:8000.")
            return 1

        if _is_port_open("127.0.0.1", 8080):
            _log("runner", "Port 8080 is already in use; skipping built-in proxy (assuming external gateway).")
        else:
            _log("runner", "Starting SentinelWAF Web-Filtering Proxy (127.0.0.1:8080)...")
            proxy_cmd = [sys.executable, "-m", "app.proxy_server"]
            proxy_proc, proxy_job, proxy_thread = _start_process(proxy_cmd, BACKEND_DIR, "proxy", backend_env)
            processes.append(("proxy", proxy_proc, proxy_job, proxy_thread))
            if not _wait_for_port(proxy_proc, "127.0.0.1", 8080, timeout=15.0):
                _log("runner", "Warning: Local proxy did not become ready on 127.0.0.1:8080.")

        if DLP_DIR.is_dir():
            if _is_port_open("127.0.0.1", 8001):
                _log("runner", "Port 8001 is already in use; using existing ZPlus DLP sidecar.")
            else:
                dlp_python = _resolve_dlp_python()
                dlp_cmd = [dlp_python, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8001"]
                if not args.no_reload:
                    dlp_cmd.append("--reload")
                _log("runner", "Starting ZPlus DLP Sidecar (http://127.0.0.1:8001)...")
                dlp_proc, dlp_job, dlp_thread = _start_process(dlp_cmd, DLP_DIR, "dlp", dlp_env)
                processes.append(("dlp", dlp_proc, dlp_job, dlp_thread))
                if not _wait_for_port(dlp_proc, "127.0.0.1", 8001, timeout=20.0):
                    _log("runner", "Warning: ZPlus DLP sidecar did not become ready on http://127.0.0.1:8001.")

        _log("runner", "Starting SentinelWAF Frontend (http://localhost:5173)...")
        _log("runner", "Press Ctrl+C to stop all services.")
        frontend_proc, frontend_job, frontend_thread = _start_process(frontend_cmd, FRONTEND_DIR, "frontend", frontend_env)
        processes.append(("frontend", frontend_proc, frontend_job, frontend_thread))

        while True:
            for name, proc, _job, _thread in processes:
                code = proc.poll()
                if code is not None:
                    _log("runner", f"{name} exited with code {code}.")
                    return code if code != 0 else 1
            time.sleep(0.25)
    except KeyboardInterrupt:
        _log("runner", "Shutdown requested.")
        return 0
    finally:
        for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            if hasattr(signal, sig_name):
                signal.signal(getattr(signal, sig_name), signal.SIG_IGN)
        for name, proc, job, thread in processes:
            _terminate_tree(proc, name, job)
            thread.join(timeout=1.0)
        _log("runner", "All services stopped.")


if __name__ == "__main__":
    raise SystemExit(main())
