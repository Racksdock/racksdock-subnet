"""Command runner: SSH, with the host key pinned to the attested key."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol


@dataclass
class CmdResult:
    rc: int
    stdout: str
    stderr: str = ""


class CommandRunner(Protocol):
    async def run(self, cmd: str, timeout: float = 600) -> CmdResult: ...

    async def close(self) -> None: ...


class SSHRunner:
    def __init__(self, host: str, port: int, username: str, client_key_path: str, host_key_line: str):
        self.host, self.port, self.username, self.client_key_path, self.host_key_line = host, port, username, client_key_path, host_key_line
        self._conn = None
        # True once an established connection ended under a command: what that command returned is unknown, not a result
        self.dropped = False

    async def _connect(self):
        import asyncssh

        if self._conn is None:
            # OpenSSH known_hosts: bare host for port 22, "[host]:port" otherwise; pin both forms
            key = " ".join(self.host_key_line.split()[:2])
            kh = asyncssh.import_known_hosts(f"{self.host} {key}\n[{self.host}]:{self.port} {key}\n")
            self._conn = await asyncssh.connect(self.host, port=self.port, username=self.username, client_keys=[self.client_key_path], known_hosts=kh, connect_timeout=30)
        return self._conn

    async def run(self, cmd: str, timeout: float = 600) -> CmdResult:
        conn = await self._connect()
        try:
            res = await asyncio.wait_for(conn.run(cmd, check=False), timeout)
        except TimeoutError:
            raise  # the command ran out of time: that is the check's own result, the connection may be fine
        except Exception:
            if conn.is_closed():
                self._lost()
            raise
        if res.exit_status is None and res.exit_signal is None:
            # the channel ended without the command's exit status: the connection went away under it (seen twice on the first
            # real node, a spot server taken back mid-run). The caller gets what arrived, as before, and `dropped` says so.
            self._lost()
        return CmdResult(res.exit_status or 0, res.stdout or "", res.stderr or "")

    def _lost(self) -> None:
        self.dropped = True
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    async def alive(self, timeout: float = 45) -> bool:
        """After a drop: does the instance still answer? Opens a new connection and runs a no-op; True clears `dropped`."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None
        try:
            conn = await asyncio.wait_for(self._connect(), timeout)
            res = await asyncio.wait_for(conn.run("true", check=False), timeout)
        except Exception:
            self._conn = None
            return False
        if res.exit_status != 0:
            return False
        self.dropped = False
        return True

    async def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
