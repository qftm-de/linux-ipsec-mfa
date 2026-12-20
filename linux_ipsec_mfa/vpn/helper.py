# SPDX-License-Identifier: GPL-2.0-or-later
"""Privilegierter Einzelverbindungs-Hilfsdienst am geschützten Unix-Socket."""

import contextlib
import ctypes
import os
import signal
import socket
import stat
import struct
import threading
from collections.abc import Callable
from pathlib import Path

from linux_ipsec_mfa.vpn.helper_auth import authorize_peer
from linux_ipsec_mfa.vpn.helper_session import HelperSession, send_json
from linux_ipsec_mfa.vpn.netconfig import XfrmNetworkManager
from linux_ipsec_mfa.vpn.protocol import DEFAULT_SOCKET_PATH, DEFAULT_WORKER_PATH

Authorizer = Callable[[int, int], bool]


def _peer_credentials(conn: socket.socket) -> tuple[int, int]:
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", raw)
    return pid, uid


class HelperServer:
    """Einzelverbindungs-Daemon am geschützten SOCK_SEQPACKET-Socket."""

    def __init__(
        self,
        *,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        worker_path: Path = DEFAULT_WORKER_PATH,
        net_manager: XfrmNetworkManager | None = None,
        authorizer: Authorizer = authorize_peer,
        disable_dumpable: bool = True,
    ) -> None:
        self._socket_path = socket_path
        self._worker_path = worker_path
        self._net = net_manager if net_manager is not None else XfrmNetworkManager()
        self._authorize = authorizer
        self._disable_dumpable = disable_dumpable
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._session_thread: threading.Thread | None = None
        self.ready = threading.Event()

    def serve_forever(self) -> None:
        if self._disable_dumpable and ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
            raise SystemExit("Speicherabbilder lassen sich nicht deaktivieren.")
        self._prepare_runtime_dir()
        self._net.recover_stale()
        self._bind_socket()
        self.ready.set()
        try:
            self._accept_loop()
        finally:
            self._wait_session()
            self._close_socket()
            self._net.cleanup()

    def stop(self) -> None:
        self._stop.set()

    def _prepare_runtime_dir(self) -> None:
        parent = self._socket_path.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        st = os.lstat(parent)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise OSError("Ungültiges Laufzeitverzeichnis.")
        if st.st_uid != os.geteuid() or (st.st_mode & 0o022) != 0:
            raise OSError("Laufzeitverzeichnis hat unsicheren Besitzer oder Schreibrechte.")

    def _bind_socket(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            self._socket_path.unlink()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        old_umask = os.umask(0o111)
        try:
            sock.bind(str(self._socket_path))
            os.chmod(self._socket_path, 0o666)
        finally:
            os.umask(old_umask)
        sock.listen(4)
        sock.settimeout(0.5)
        self._sock = sock

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            conn.settimeout(1.0)
            if self._session_thread is not None and self._session_thread.is_alive():
                send_json(
                    conn, {"type": "error", "message": "Es läuft bereits eine aktive VPN-Sitzung."}
                )
                conn.close()
                continue
            pid, uid = _peer_credentials(conn)
            if not self._authorize(pid, uid):
                send_json(conn, {"type": "error", "message": "Zugriff nicht autorisiert."})
                conn.close()
                continue
            self._session_thread = threading.Thread(
                target=self._run_session, args=(conn,), daemon=True
            )
            self._session_thread.start()

    def _run_session(self, conn: socket.socket) -> None:
        with conn:
            HelperSession(conn, self._worker_path, self._net, self._stop).run()

    def _wait_session(self) -> None:
        if self._session_thread is not None:
            self._session_thread.join(timeout=6)
            self._session_thread = None

    def _close_socket(self) -> None:
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None
        with contextlib.suppress(OSError):
            self._socket_path.unlink()


def main() -> int:
    server = HelperServer()

    def _handle_signal(_signum: int, _frame: object) -> None:
        server.stop()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
