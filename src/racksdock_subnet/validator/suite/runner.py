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
        res = await asyncio.wait_for(conn.run(cmd, check=False), timeout)
        return CmdResult(res.exit_status or 0, res.stdout or "", res.stderr or "")

    async def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
