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
    """Shells out to NVIDIA's nvattest (Attestation SDK, packages nvattest + libnvat in NVIDIA's apt repository).

    Command (checked against the SDK 2.1.0 source):
      nvattest --format json collect-evidence --device gpu --nonce <hex> --gpu-evidence-source corelib --gpu-architecture blackwell
    Output: {"evidences": [{"arch","nonce","evidence","certificate"}...], "result_code": 0, "result_message": "..."}; evidence and
    certificate (the PEM chain) are base64. The process exit status is the result code.

    Evidence source: `corelib` reads the GPUs in-band through libcorelib.so.1 (package libcorelib1), needs root, works outside
    confidential-computing mode and supports Blackwell only; `nvml` goes through the driver and is the source for
    confidential-computing mode.
    """

    name = "nvattest"

    def __init__(self, binary: str = "nvattest", evidence_source: str = "corelib", gpu_architecture: str | None = "blackwell"):
        self.binary = binary
        self.evidence_source = evidence_source
        self.gpu_architecture = gpu_architecture

    def inventory(self) -> list[GpuInventory]:
        from .inventory import nvidia_smi_inventory

        return nvidia_smi_inventory()

    def command(self, nonce_hex: str) -> list[str]:
        cmd = [self.binary, "--format", "json", "collect-evidence", "--device", "gpu", "--nonce", nonce_hex,
               "--gpu-evidence-source", self.evidence_source]
        if self.evidence_source == "corelib" and self.gpu_architecture:
            cmd += ["--gpu-architecture", self.gpu_architecture]
        return cmd

    def collect(self, nonce_hex: str) -> EvidenceBundle:
        if shutil.which(self.binary) is None:
            raise RuntimeError(f"{self.binary} not found: install NVIDIA's nvattest package (and libcorelib1 for the corelib source)")
        proc = subprocess.run(self.command(nonce_hex), capture_output=True, text=True, timeout=120)
        try:
            data = json.loads(proc.stdout) if proc.stdout.strip() else {}
        except json.JSONDecodeError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        code = data.get("result_code", proc.returncode)
        if proc.returncode != 0 or str(code) not in ("0", "SUCCESS", "success"):
            # nvattest explains a failure on stderr (missing libcorelib.so.1, not root, unsupported GPU, driver not loaded)
            detail = "; ".join(x for x in (str(data.get("result_message") or ""), proc.stderr.strip()[-400:]) if x)
            raise RuntimeError(f"nvattest collect-evidence failed (source {self.evidence_source}, exit {proc.returncode}, result {code}): {detail or 'no message'}")
        if not data.get("evidences"):
            raise RuntimeError(f"nvattest collect-evidence returned no GPU evidence (source {self.evidence_source})")
        devices = []
        for i, e in enumerate(data["evidences"]):
            devices.append(DeviceEvidence(arch=e.get("arch", ""), nonce=e.get("nonce", nonce_hex), evidence=e.get("evidence", ""),
                                          certificate=e.get("certificate", ""), index=i))
        return EvidenceBundle(nonce=nonce_hex, devices=devices, collector=self.name)
