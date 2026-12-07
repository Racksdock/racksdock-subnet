from __future__ import annotations

import os
from dataclasses import dataclass

TRUST_MODE = "prod"  # GPU evidence is NVIDIA device attestation, verified with nvattest


@dataclass
class TrustConfig:
    mode: str = TRUST_MODE
    nvattest_bin: str = "nvattest"
    nras_url: str | None = None
    rim_url: str | None = None

    def __post_init__(self) -> None:
        if self.mode != TRUST_MODE:
            raise ValueError(f"trust mode {self.mode!r} is not supported: the only mode is {TRUST_MODE!r} (RACKSDOCK_TRUST_MODE)")

    @classmethod
    def from_env(cls) -> TrustConfig:
        return cls(
            mode=os.environ.get("RACKSDOCK_TRUST_MODE", TRUST_MODE),
            nvattest_bin=os.environ.get("RACKSDOCK_NVATTEST_BIN", "nvattest"),
            nras_url=os.environ.get("RACKSDOCK_NRAS_URL"),
            rim_url=os.environ.get("RACKSDOCK_RIM_URL"),
        )
