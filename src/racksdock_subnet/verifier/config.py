from __future__ import annotations

import os
from dataclasses import dataclass

TRUST_MODE = "prod"  # GPU evidence is NVIDIA device attestation, verified with nvattest
# how nvattest reads GPU evidence on the node. corelib: NVIDIA's in-band SPDM library (libcorelib.so.1), the source for hosts
# that are NOT in confidential-computing mode; it needs root and supports Blackwell only. nvml: through the driver, the
# source NVIDIA documents for confidential-computing mode.
EVIDENCE_SOURCES = ("corelib", "nvml")


@dataclass
class TrustConfig:
    mode: str = TRUST_MODE
    nvattest_bin: str = "nvattest"
    nras_url: str | None = None
    rim_url: str | None = None
    ocsp_url: str | None = None
    evidence_source: str = "corelib"
    gpu_architecture: str = "blackwell"  # passed to nvattest with the corelib source (the only value it accepts today)

    def __post_init__(self) -> None:
        if self.mode != TRUST_MODE:
            raise ValueError(f"trust mode {self.mode!r} is not supported: the only mode is {TRUST_MODE!r} (RACKSDOCK_TRUST_MODE)")
        if self.evidence_source not in EVIDENCE_SOURCES:
            raise ValueError(f"evidence source {self.evidence_source!r} is not supported (RACKSDOCK_NVATTEST_EVIDENCE_SOURCE: {' | '.join(EVIDENCE_SOURCES)})")

    @classmethod
    def from_env(cls) -> TrustConfig:
        return cls(
            mode=os.environ.get("RACKSDOCK_TRUST_MODE", TRUST_MODE),
            nvattest_bin=os.environ.get("RACKSDOCK_NVATTEST_BIN", "nvattest"),
            nras_url=os.environ.get("RACKSDOCK_NRAS_URL"),
            rim_url=os.environ.get("RACKSDOCK_RIM_URL"),
            ocsp_url=os.environ.get("RACKSDOCK_OCSP_URL"),
            evidence_source=os.environ.get("RACKSDOCK_NVATTEST_EVIDENCE_SOURCE", "corelib"),
            gpu_architecture=os.environ.get("RACKSDOCK_NVATTEST_GPU_ARCH", "blackwell"),
        )
