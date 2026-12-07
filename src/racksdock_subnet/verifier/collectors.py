"""Evidence collectors: produce an EvidenceBundle for a given nonce."""
from __future__ import annotations

import json
import shutil
import subprocess
from typing import Protocol

from racksdock_subnet.core.schemas import DeviceEvidence, EvidenceBundle

from .inventory import GpuInventory


class EvidenceCollector(Protocol):
    name: str

    def collect(self, nonce_hex: str) -> EvidenceBundle: ...

    def inventory(self) -> list[GpuInventory]: ...


class NvattestCliCollector:
    """Shells out to NVIDIA's nvattest (Attestation SDK 2.x CLI).

    Command (to confirm against the pinned SDK release):
      nvattest collect-evidence --device gpu --nonce <hex> --gpu-evidence-source nvml --format json
    Output: {"evidences": [{"arch","nonce","evidence","certificate"}...], "result_code", "result_message"}
    """

    name = "nvattest"

    def __init__(self, binary: str = "nvattest", evidence_source: str = "nvml", gpu_architecture: str | None = None):
        self.binary = binary
        self.evidence_source = evidence_source
        self.gpu_architecture = gpu_architecture

    def inventory(self) -> list[GpuInventory]:
        from .inventory import nvidia_smi_inventory

        return nvidia_smi_inventory()

    def collect(self, nonce_hex: str) -> EvidenceBundle:
        if shutil.which(self.binary) is None:
            raise RuntimeError(f"{self.binary} not found")
        cmd = [self.binary, "--format", "json", "collect-evidence", "--device", "gpu", "--nonce", nonce_hex,
               "--gpu-evidence-source", self.evidence_source]
        if self.evidence_source == "corelib" and self.gpu_architecture:
            cmd += ["--gpu-architecture", self.gpu_architecture]
        out = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120).stdout
        data = json.loads(out)
        if str(data.get("result_code", "0")) not in ("0", "SUCCESS", "success"):
            raise RuntimeError(f"nvattest collect-evidence failed: {data.get('result_message')}")
        devices = []
        for i, e in enumerate(data.get("evidences", [])):
            devices.append(DeviceEvidence(arch=e.get("arch", ""), nonce=e.get("nonce", nonce_hex), evidence=e.get("evidence", ""),
                                          certificate=e.get("certificate", ""), index=i))
        return EvidenceBundle(nonce=nonce_hex, devices=devices, collector=self.name)
