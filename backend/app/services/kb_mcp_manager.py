"""漏洞库 MCP HTTP 进程管理：由设置页启停，支持自定义端口。"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

from ..config import ROOT_DIR, settings

_IS_WIN = sys.platform == "win32"
_BACKEND_DIR = ROOT_DIR / "backend"


@dataclass
class KbMcpStatus:
    running: bool
    host: str
    port: int
    url: str
    auth_enabled: bool
    pid: int | None = None
    error: str | None = None
    started_at: float | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "host": self.host,
            "port": self.port,
            "url": self.url,
            "auth_enabled": self.auth_enabled,
            "pid": self.pid,
            "error": self.error,
            "started_at": self.started_at,
        }


def _display_host(host: str) -> str:
    return "127.0.0.1" if host in {"0.0.0.0", "::"} else host


def _is_loopback(host: str) -> bool:
    return host in {"127.0.0.1", "localhost", "::1", "[::1]"}


class KbMcpManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._host = (settings.kb_mcp_host or "127.0.0.1").strip() or "127.0.0.1"
        self._port = int(settings.kb_mcp_port or 8765)
        self._token = (settings.kb_token or "").strip()
        self._started_at: float | None = None
        self._error: str | None = None

    def _alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _reap_if_dead(self) -> None:
        if self._proc is not None and self._proc.poll() is not None:
            code = self._proc.returncode
            if code not in (0, None) and not self._error:
                self._error = f"MCP 进程已退出 (code={code})"
            self._proc = None
            self._started_at = None

    def _status_unlocked(self) -> KbMcpStatus:
        running = self._alive()
        return KbMcpStatus(
            running=running,
            host=self._host,
            port=self._port,
            url=f"http://{_display_host(self._host)}:{self._port}/mcp",
            auth_enabled=bool(self._token),
            pid=self._proc.pid if running and self._proc else None,
            error=None if running else self._error,
            started_at=self._started_at if running else None,
        )

    def status(self) -> KbMcpStatus:
        with self._lock:
            self._reap_if_dead()
            return self._status_unlocked()

    def configure(
        self,
        *,
        host: str | None = None,
        port: int | None = None,
        token: str | None = None,
    ) -> None:
        """更新期望配置（不启停进程）。运行中改端口需先 stop 再 start。"""
        with self._lock:
            if host is not None:
                self._host = host.strip() or "127.0.0.1"
            if port is not None:
                p = int(port)
                if p < 1 or p > 65535:
                    raise ValueError("端口必须在 1–65535")
                self._port = p
            if token is not None:
                self._token = token.strip()

    def start(
        self,
        *,
        host: str | None = None,
        port: int | None = None,
        token: str | None = None,
    ) -> KbMcpStatus:
        with self._lock:
            self._reap_if_dead()
            if self._alive():
                raise RuntimeError("漏洞库 MCP 已在运行，请先停止再启动")

            host_v = (host if host is not None else self._host).strip() or "127.0.0.1"
            port_v = int(port if port is not None else self._port)
            if port_v < 1 or port_v > 65535:
                raise ValueError("端口必须在 1–65535")
            token_v = self._token if token is None else token.strip()

            if not _is_loopback(host_v) and not token_v:
                raise ValueError("非本机绑定时必须设置访问令牌")

            cmd = [
                sys.executable,
                "-m",
                "app.mcp.vuln_kb_server",
                "--transport",
                "http",
                "--host",
                host_v,
                "--port",
                str(port_v),
            ]
            if token_v:
                cmd += ["--token", token_v]

            env = os.environ.copy()
            env.setdefault("PYTHONUNBUFFERED", "1")
            env["PYTHONPATH"] = (
                str(_BACKEND_DIR)
                if not env.get("PYTHONPATH")
                else f"{_BACKEND_DIR}{os.pathsep}{env['PYTHONPATH']}"
            )

            try:
                self._proc = subprocess.Popen(
                    cmd,
                    cwd=str(_BACKEND_DIR),
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    **(
                        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
                        if _IS_WIN
                        else {"start_new_session": True}
                    ),
                )
            except OSError as exc:
                self._error = str(exc)
                raise RuntimeError(f"启动 MCP 失败: {exc}") from exc

            time.sleep(0.4)
            if self._proc.poll() is not None:
                err = ""
                try:
                    err = (self._proc.stderr.read() if self._proc.stderr else "") or ""
                except Exception:  # noqa: BLE001
                    pass
                code = self._proc.returncode
                self._proc = None
                self._error = (err.strip() or f"MCP 启动失败 (code={code})")[:500]
                raise RuntimeError(self._error)

            self._host = host_v
            self._port = port_v
            self._token = token_v
            self._started_at = time.time()
            self._error = None
            return self._status_unlocked()

    def stop(self) -> KbMcpStatus:
        with self._lock:
            self._reap_if_dead()
            if not self._alive() or self._proc is None:
                self._error = None
                return self._status_unlocked()

            proc = self._proc
            self._terminate_proc(proc)
            self._proc = None
            self._started_at = None
            self._error = None
            return self._status_unlocked()

    def _terminate_proc(self, proc: subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        if _IS_WIN:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            except OSError:
                try:
                    proc.terminate()
                except Exception:  # noqa: BLE001
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            return

        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.terminate()
            except Exception:  # noqa: BLE001
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            try:
                proc.wait(timeout=2)
            except Exception:  # noqa: BLE001
                pass


kb_mcp_manager = KbMcpManager()
