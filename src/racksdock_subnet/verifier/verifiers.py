"""Verifiers: check an EvidenceBundle against an expected nonce and produce a VerificationResult."""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Protocol

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from racksdock_subnet.core import specdata
from racksdock_subnet.core.identity import gpu_id_from_cert_pem
from racksdock_subnet.core.profile import current
from racksdock_subnet.core.schemas import EvidenceBundle, VerificationResult

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


class Verifier(Protocol):
    name: str

    def verify(self, bundle: EvidenceBundle, expected_nonce: str) -> VerificationResult: ...


def split_chain(pem_chain: str | bytes) -> list[x509.Certificate]:
    """Certificates of a chain, leaf first. Accepts PEM text, or the base64 of that PEM text: nvattest serialises a device's
    chain that way (the `certificate` field of its evidence JSON)."""
    data = pem_chain.encode() if isinstance(pem_chain, str) else pem_chain
    found = PEM_RE.findall(data)
    if not found and data.strip():
        try:
            found = PEM_RE.findall(base64.b64decode(data, validate=False))
        except (binascii.Error, ValueError):
            found = []
    return [x509.load_pem_x509_certificate(m) for m in found]


def _verify_signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        else:
            return False
        return True
    except InvalidSignature:
        return False


def verify_chain(chain: list[x509.Certificate], trusted_root: x509.Certificate) -> tuple[bool, str | None]:
    """leaf -> ... -> root. Every cert must be signed by the next; last must be signed by the trusted root (or be it)."""
    if not chain:
        return False, "empty chain"
    now = dt.datetime.now(dt.UTC)
    for c in chain:
        if not (c.not_valid_before_utc <= now <= c.not_valid_after_utc):
            return False, f"certificate {c.subject.rfc4514_string()} outside validity"
    for child, parent in zip(chain, chain[1:]):
        if child.issuer != parent.subject or not _verify_signed_by(child, parent):
            return False, f"{child.subject.rfc4514_string()} not signed by {parent.subject.rfc4514_string()}"
    last = chain[-1]
    if last.fingerprint(hashes.SHA256()) == trusted_root.fingerprint(hashes.SHA256()):
        return True, None
    if last.issuer == trusted_root.subject and _verify_signed_by(last, trusted_root):
        return True, None
    return False, "chain does not terminate at the trusted root"


def measurements_hash(per_device: list[list[str]]) -> str:
    h = hashlib.sha256()
    for ms in per_device:
        h.update(",".join(sorted(ms)).encode())
        h.update(b"|")
    return "sha256:" + h.hexdigest()


CMW_COLLECTION = "tag:nvidia.com,2026:verifier-input/profiles/base/pre-1.0.0"
CMW_ITEM = "tag:nvidia.com,2026:evidence-item/v1"
CMW_NONCE = "application/octet-stream"
CMW_TRANSCRIPT = "application/vnd.nvidia.spdm-measurement-transcript"
CMW_CHAIN = "application/vnd.nvidia.pem-cert-chain"
# attest-v2 needs a relying-party policy and exits 0 when the result matches it, 1 when it does not. This one is NVIDIA's
# full meaning of success; the verdict used here is read from the result itself (see NvattestVerifier).
AFFIRMING_POLICY = 'package policy\n\ndefault nv_match := false\n\nnv_match {\n    input.ear_status == "affirming"\n}\n'


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def evidence_cmw(bundle: EvidenceBundle, nonce_hex: str) -> dict:
    """The input of NVIDIA's CoRIM verifier (a "CMW collection") for evidence collected with `nvattest collect-evidence`:
    per GPU the same SPDM transcript and certificate chain, base64url without padding, each bound to the nonce we expect.
    This is the conversion nvattest itself does in collect-evidence-v2 (nvat_cmw_collection_create_from_gpu_evidence)."""
    nonce = [CMW_NONCE, _b64u(bytes.fromhex(nonce_hex))]
    cmw: dict = {"__cmwc_t": CMW_COLLECTION, "nonce": nonce}
    for i, d in enumerate(bundle.devices):
        chain = split_chain(d.certificate)
        if not chain:
            raise ValueError(f"device {i}: no certificate chain")
        pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain)
        cmw[f"gpu_{i}"] = {"__cmwc_t": CMW_ITEM, "evidence": [CMW_TRANSCRIPT, _b64u(base64.b64decode(d.evidence, validate=True))],
                           "certificate": [CMW_CHAIN, _b64u(pem)], "nonce": nonce}
    return cmw


class NvattestVerifier:
    """Production verifier: NVIDIA's CoRIM verifier (`nvattest attest-v2`, SDK 2.1) on the evidence a node collected.

    Command:
      nvattest --format json attest-v2 --evidence-source file --evidence-file <cmw> --nonce <hex> --relying-party-policy <rego>
    It prints its result (an "EAR") as JSON and exits 0 or 1; any other exit is an error. Per GPU (`submods.gpu_<i>`) we read:
      ear_verifier_claims.ear_nvidia_evidence.signature_verified  true only when the device certificate chain ends at NVIDIA's
          root, no certificate in it is expired or revoked (OCSP), and the GPU's key signed this evidence
      ear_verifier_claims.ear_nvidia_evidence.nonce_match         the evidence answers the nonce we sent
      ear_verifier_claims.ear_nvidia_evidence.akpub               the GPU's public key, which must be the leaf certificate's
      ear_attester_claims.hwmodel                                 the chip, from the device certificate ("GB110" for a B300)
      ear_verifier_claims.ear_nvidia_evidence_rim_cmp             measured firmware against NVIDIA's published reference
      ear_status                                                  "affirming" only when that reference exists and matches

    A GPU passes when its identity is proven (signature, nonce, key) and its chip is an approved one. Its firmware is compared
    with NVIDIA's reference whenever NVIDIA's RIM service has one for it, and a mismatch fails the GPU. A missing reference does
    not: NVIDIA publishes none for B300 firmware read outside confidential-computing mode today (checked on a real node,
    2026-12-07: "RIM fetch failed"). `raw_claims["firmware_reference"]` records per GPU which of the two happened.

    The older `nvattest attest` cannot be used here: it needs the driver version inside the evidence, which a GPU reports only
    in confidential-computing mode ("SPDM Field Not Found" otherwise).
    gpu_ids are derived locally from the leaf certificate of each device's chain.
    """

    name = "nvattest"

    def __init__(self, binary: str = "nvattest", expected_devices: int | None = None, approved_hwmodels: list[str] | None = None):
        self.expected = expected_devices if expected_devices is not None else current().gpu_count
        self.binary = binary
        models = approved_hwmodels if approved_hwmodels is not None else [m for e in specdata.approved_gpu_entries() for m in e.get("attested_hwmodels", [])]
        self.approved_hwmodels = {m.upper() for m in models}

    def _appraise(self, bundle: EvidenceBundle, expected_nonce: str) -> dict:
        """NVIDIA's result for the bundle. Raises RuntimeError when nvattest gives none."""
        with tempfile.TemporaryDirectory() as td:
            evidence, policy = Path(td) / "evidence.cmw.json", Path(td) / "policy.rego"
            evidence.write_text(json.dumps(evidence_cmw(bundle, expected_nonce)))
            policy.write_text(AFFIRMING_POLICY)
            cmd = [self.binary, "--format", "json", "attest-v2", "--evidence-source", "file", "--evidence-file", str(evidence),
                   "--nonce", expected_nonce, "--relying-party-policy", str(policy)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        try:
            ear = json.loads(proc.stdout) if proc.stdout.strip() else None
        except json.JSONDecodeError:
            ear = None
        if proc.returncode not in (0, 1) or not isinstance(ear, dict) or not isinstance(ear.get("submods"), dict):
            raise RuntimeError(f"nvattest attest-v2 exit {proc.returncode} without a result: {proc.stderr.strip()[-400:] or proc.stdout.strip()[-200:]}")
        ear.pop("ear_jwt", None)  # the same result again, as a token
        return ear

    def verify(self, bundle: EvidenceBundle, expected_nonce: str) -> VerificationResult:
        res = VerificationResult(ok=False, verifier=self.name)
        if shutil.which(self.binary) is None:
            res.errors.append(f"{self.binary} not found")
            return res
        if bundle.nonce != expected_nonce:
            res.errors.append("bundle nonce != expected nonce")
        leaves: list[x509.Certificate | None] = []
        for i, d in enumerate(bundle.devices):
            try:
                leaf = split_chain(d.certificate)[0]
                leaves.append(leaf)
                res.gpu_ids.append(gpu_id_from_cert_pem(leaf.public_bytes(serialization.Encoding.PEM)))
                res.arch = res.arch or d.arch
            except Exception as e:
                leaves.append(None)
                res.errors.append(f"device {i}: cannot parse certificate ({e})")
        if len(res.gpu_ids) != self.expected:
            res.errors.append(f"expected {self.expected} device identities, got {len(res.gpu_ids)}")
        if len(set(res.gpu_ids)) != len(res.gpu_ids):
            res.errors.append("the same device identity appears more than once")
        if res.errors:
            return res
        try:
            ear = self._appraise(bundle, expected_nonce)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            res.errors.append(str(e))
            return res
        res.raw_claims = ear
        res.chain_ok = res.nonce_ok = res.arch_ok = res.measurements_ok = True
        reference: dict[str, str] = {}
        nonce_b64u = _b64u(bytes.fromhex(expected_nonce))
        for i, leaf in enumerate(leaves):
            sub = ear["submods"].get(f"gpu_{i}")
            if not isinstance(sub, dict):
                res.chain_ok = False
                res.errors.append(f"gpu {i}: no result from nvattest")
                continue
            verifier_claims = sub.get("ear_verifier_claims") or {}
            ev = verifier_claims.get("ear_nvidia_evidence") or {}
            why = "; ".join(str(e.get("message", "")) for e in sub.get("ear_nvidia_error_details") or [] if isinstance(e, dict))
            if ev.get("signature_verified") is not True:
                res.chain_ok = False
                res.errors.append(f"gpu {i}: NVIDIA device signature not verified ({why or 'no reason given'})")
            elif not _same_key(ev.get("akpub"), leaf):
                res.chain_ok = False
                res.errors.append(f"gpu {i}: the verified key is not the leaf certificate's key")
            if ev.get("nonce_match") is not True or sub.get("eat_nonce") != nonce_b64u:
                res.nonce_ok = False
                res.errors.append(f"gpu {i}: evidence does not answer the expected nonce")
            model = str((sub.get("ear_attester_claims") or {}).get("hwmodel") or "")
            res.hwmodel = res.hwmodel or model or None
            if model.upper() not in self.approved_hwmodels:
                res.arch_ok = False
                res.errors.append(f"gpu {i}: attested chip {model or 'unknown'!r} is not approved ({', '.join(sorted(self.approved_hwmodels))})")
            mismatched = (verifier_claims.get("ear_nvidia_evidence_rim_cmp") or {}).get("mismatched_env") or []
            if sub.get("ear_status") == "affirming":
                reference[f"gpu_{i}"] = "matched"
            elif mismatched:
                reference[f"gpu_{i}"] = "mismatch"
                res.measurements_ok = False
                res.errors.append(f"gpu {i}: firmware does not match NVIDIA's reference ({why or len(mismatched)})")
            else:
                reference[f"gpu_{i}"] = f"not compared: {why or 'no reference'}"
        res.raw_claims["firmware_reference"] = reference
        res.ok = not res.errors and res.chain_ok and res.nonce_ok and res.arch_ok and res.measurements_ok
        return res


def _same_key(akpub_pem, leaf: x509.Certificate | None) -> bool:
    """True when nvattest's verified public key is the key in the leaf certificate our gpu_id comes from."""
    if not isinstance(akpub_pem, str) or leaf is None:
        return False
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    try:
        return serialization.load_pem_public_key(akpub_pem.encode()).public_bytes(*spki) == leaf.public_key().public_bytes(*spki)
    except ValueError:
        return False


def build_verifier(cfg, expected_devices: int | None = None) -> Verifier:
    """Factory from TrustConfig. expected_devices defaults to the active profile's gpu_count."""
    return NvattestVerifier(binary=cfg.nvattest_bin, expected_devices=expected_devices)


def build_collector(cfg):
    from .collectors import NvattestCliCollector

    return NvattestCliCollector(binary=cfg.nvattest_bin, evidence_source=cfg.evidence_source, gpu_architecture=cfg.gpu_architecture)
