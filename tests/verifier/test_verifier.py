"""SKU allowlist checks and the trust configuration."""
import pytest

from racksdock_subnet.core.nonce import new_nonce_hex
from racksdock_subnet.core.schemas import EvidenceBundle
from racksdock_subnet.verifier.collectors import NvattestCliCollector
from racksdock_subnet.verifier.config import TrustConfig
from racksdock_subnet.verifier.inventory import GpuInventory
from racksdock_subnet.verifier.sku import check_sku
from racksdock_subnet.verifier.verifiers import NvattestVerifier, build_collector, build_verifier


def b300_inventory(n: int = 8) -> list[GpuInventory]:
    return [GpuInventory(index=i, name="NVIDIA B300", serial=f"16500012{i:02d}", pci_device_id="10de:3182", board_part="692-2G540-0216-000", vbios="97.10.3A.00.01",
                         memory_total_mib=275 * 1024, power_limit_w=1100.0) for i in range(n)]


def test_sku_check_accepts_the_approved_b300():
    ok, errors, details = check_sku(b300_inventory())
    assert ok, errors
    assert details["pci_device_ids"] == ["10de:3182"] and details["board_parts"] == ["692-2G540-0216-000"]


def test_sku_check_rejects_what_the_allowlist_does_not_cover():
    inv = b300_inventory()
    inv[0].pci_device_id = "10de:2330"
    ok, errors, _ = check_sku(inv)
    assert not ok and "not in allowlist" in errors[0]
    inv = b300_inventory()
    inv[0].memory_total_mib = 100 * 1024
    ok, errors, _ = check_sku(inv)
    assert not ok and "below floor" in errors[0]
    inv = b300_inventory()
    inv[1].board_part = "900-0000-000"
    ok, errors, _ = check_sku(inv)
    assert not ok and "board part" in errors[0]
    inv = b300_inventory()
    inv[2].vbios = "96.00.00.00.01"
    ok, errors, _ = check_sku(inv)
    assert not ok and "vbios" in errors[0]
    ok, errors, _ = check_sku(b300_inventory(7))
    assert not ok and "expected 8 GPUs" in errors[0]
    assert check_sku(b300_inventory(4), expected=4)[0]


def test_unconfirmed_sku_is_not_accepted_by_model_name(monkeypatch):
    """An allowlist entry still marked to_confirm (pci id TBD) accepts nothing: an unknown pci id is an error."""
    from racksdock_subnet.core import specdata

    placeholder = [{"pci_device_id": "10de:TBD", "to_confirm": True, "board_part_numbers": [], "vbios_min": "", "vbios_max": "", "hbm_usable_floor_gb": 0,
                    "arch": "blackwell", "hwmodel_patterns": ["B400"]}]
    monkeypatch.setattr(specdata, "approved_gpu_entries", lambda: placeholder)
    inv = [GpuInventory(index=i, name="NVIDIA B400 SXM7", serial=f"S{i}", pci_device_id="10de:2b45", vbios="98.10.3A.00.01", memory_total_mib=288 * 1024, power_limit_w=1400.0,
                        board_part="900-2G530-0040-000") for i in range(8)]
    ok, errors, details = check_sku(inv, expected=8)
    assert not ok and "not in allowlist" in errors[0] and "unconfirmed_sku" not in details


def test_trust_mode_is_nvidia_attestation_only(monkeypatch):
    assert TrustConfig().mode == "prod"
    monkeypatch.setenv("RACKSDOCK_TRUST_MODE", "prod")
    monkeypatch.setenv("RACKSDOCK_NVATTEST_BIN", "/opt/nvattest")
    cfg = TrustConfig.from_env()
    assert cfg.mode == "prod" and cfg.nvattest_bin == "/opt/nvattest"
    monkeypatch.setenv("RACKSDOCK_TRUST_MODE", "dev")
    with pytest.raises(ValueError, match="not supported"):
        TrustConfig.from_env()
    v = build_verifier(cfg, expected_devices=4)
    assert isinstance(v, NvattestVerifier) and v.expected == 4 and v.binary == "/opt/nvattest"
    assert v.approved_hwmodels == {"GB110"}  # the chip a B300's device certificate names
    assert build_verifier(cfg).expected == 8  # the profile's GPU count
    c = build_collector(cfg)
    assert isinstance(c, NvattestCliCollector) and c.binary == "/opt/nvattest"


def test_evidence_is_rejected_when_nvattest_is_missing():
    n = new_nonce_hex()
    res = NvattestVerifier(binary="/nonexistent/nvattest").verify(EvidenceBundle(nonce=n, devices=[], collector="nvattest"), n)
    assert not res.ok and "not found" in res.errors[0]
    with pytest.raises(RuntimeError, match="not found"):
        NvattestCliCollector(binary="/nonexistent/nvattest").collect(n)


# ---- NVIDIA's nvattest: the command lines we run and the JSON we exchange with it (shapes taken from the SDK 2.1.0 source) ----

def _device_chain_b64() -> tuple[str, str]:
    """A device certificate chain the way nvattest serialises it (base64 of the PEM text), and the leaf PEM."""
    import base64
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.UTC)
    pems = []
    for cn in ("gpu leaf", "gpu issuer"):
        key = ec.generate_private_key(ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA384()))
        pems.append(cert.public_bytes(serialization.Encoding.PEM))
    return base64.b64encode(b"".join(pems)).decode(), pems[0].decode()


def _fake_nvattest(tmp_path, body: str):
    """An executable standing in for nvattest: records its arguments (and the evidence file it was given), then runs `body`."""
    import sys

    exe = tmp_path / "nvattest"
    exe.write_text(f"#!{sys.executable}\nimport json, sys\nargs = sys.argv[1:]\n"
                   f"rec = {{'args': args}}\n"
                   f"if '--evidence-file' in args:\n    rec['file'] = json.load(open(args[args.index('--evidence-file') + 1]))\n"
                   f"open({str(tmp_path / 'call.json')!r}, 'w').write(json.dumps(rec))\n{body}\n")
    exe.chmod(0o755)
    return exe


def _call(tmp_path) -> dict:
    import json

    return json.loads((tmp_path / "call.json").read_text())


def test_certificate_chains_are_read_from_pem_and_from_the_base64_nvattest_prints():
    from racksdock_subnet.core.identity import gpu_id_from_cert_pem
    from racksdock_subnet.verifier.verifiers import split_chain

    b64, leaf_pem = _device_chain_b64()
    import base64

    from_b64, from_pem = split_chain(b64), split_chain(base64.b64decode(b64))
    assert len(from_b64) == len(from_pem) == 2
    assert from_b64[0].subject == from_pem[0].subject and from_b64[0].subject.rfc4514_string() == "CN=gpu leaf"
    assert gpu_id_from_cert_pem(leaf_pem).startswith("sha256:")
    assert split_chain("") == [] and split_chain("not a certificate") == []


def test_evidence_is_collected_in_band_as_root_tooling_expects_and_parsed(tmp_path):
    b64, _ = _device_chain_b64()
    nonce = new_nonce_hex()
    exe = _fake_nvattest(tmp_path, "nonce = args[args.index('--nonce') + 1]\n"
                         f"print(json.dumps({{'result_code': 0, 'result_message': 'Ok', 'evidences': [{{'arch': 'BLACKWELL', 'nonce': nonce, 'evidence': 'EeAB', 'certificate': {b64!r}}}] * 2}}))")
    bundle = build_collector(TrustConfig(nvattest_bin=str(exe))).collect(nonce)
    args = _call(tmp_path)["args"]
    assert args == ["--format", "json", "collect-evidence", "--device", "gpu", "--nonce", nonce, "--gpu-evidence-source", "corelib", "--gpu-architecture", "blackwell"]
    assert bundle.nonce == nonce and bundle.collector == "nvattest" and [d.index for d in bundle.devices] == [0, 1]
    assert bundle.devices[0].arch == "BLACKWELL" and bundle.devices[0].certificate == b64
    # the driver source (confidential-computing hosts) takes no architecture
    NvattestCliCollector(str(exe), evidence_source="nvml").collect(nonce)
    assert _call(tmp_path)["args"][-2:] == ["--gpu-evidence-source", "nvml"]


def test_a_failed_collection_says_why(tmp_path):
    exe = _fake_nvattest(tmp_path, "print(json.dumps({'result_code': 607, 'result_message': 'Failed to initialize Corelib', 'evidences': None}))\n"
                         "sys.stderr.write('Ensure libcorelib.so.1 is installed and available in the library search path.\\n')\nsys.exit(95)")
    with pytest.raises(RuntimeError) as e:
        NvattestCliCollector(str(exe)).collect(new_nonce_hex())
    assert "Failed to initialize Corelib" in str(e.value) and "libcorelib.so.1" in str(e.value) and "source corelib" in str(e.value)
    # a zero exit status with no evidence is a failure too
    exe = _fake_nvattest(tmp_path, "print(json.dumps({'result_code': 0, 'result_message': 'Ok', 'evidences': []}))")
    with pytest.raises(RuntimeError, match="no GPU evidence"):
        NvattestCliCollector(str(exe)).collect(new_nonce_hex())


def test_unknown_evidence_source_is_refused(monkeypatch):
    with pytest.raises(ValueError, match="RACKSDOCK_NVATTEST_EVIDENCE_SOURCE"):
        TrustConfig(evidence_source="file")
    monkeypatch.setenv("RACKSDOCK_NVATTEST_EVIDENCE_SOURCE", "nvml")
    assert TrustConfig.from_env().evidence_source == "nvml"
    monkeypatch.delenv("RACKSDOCK_NVATTEST_EVIDENCE_SOURCE")
    assert (TrustConfig.from_env().evidence_source, TrustConfig.from_env().gpu_architecture) == ("corelib", "blackwell")


def _akpub(leaf_pem: str) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    key = x509.load_pem_x509_certificate(leaf_pem.encode()).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _b64u(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _node(nonce: str, n: int = 2) -> tuple[EvidenceBundle, list[str]]:
    """Evidence of n GPUs, each with its own certificate chain, and the leaf certificates."""
    from racksdock_subnet.core.schemas import DeviceEvidence

    chains = [_device_chain_b64() for _ in range(n)]
    devices = [DeviceEvidence(arch="BLACKWELL", nonce=nonce, evidence="EeAB", certificate=b64, index=i) for i, (b64, _) in enumerate(chains)]
    return EvidenceBundle(nonce=nonce, collector="nvattest", devices=devices), [leaf for _, leaf in chains]


NO_REFERENCE = [{"code": 104, "message": "RIM fetch failed: https://rim.attestation.nvidia.com/v1/rim/NV_GPU_VBIOS_GB110_0793_971064000C"}]


def _ear(nonce: str, leaves: list[str], status: str = "contraindicated", errors: list | None = NO_REFERENCE) -> dict:
    """What `nvattest attest-v2` prints for GPUs whose identity it verified. The default is what a real B300 node gives today:
    NVIDIA's RIM service has no reference for the firmware, so the status is not "affirming"."""
    eat_nonce = _b64u(bytes.fromhex(nonce))
    submods = {}
    for i, leaf in enumerate(leaves):
        submods[f"gpu_{i}"] = {
            "ear_status": status, "eat_nonce": eat_nonce, "eat_profile": "tag:nvidia.com,2026-05:ear/profiles/gpu/1.0.0", "ear_attester_claims": {"hwmodel": "GB110"},
            "ear_verifier_claims": {"ear_nvidia_evidence": {"akpub": _akpub(leaf), "nonce_match": True, "parsed": True, "signature_verified": True,
                                                           "cert_chain": [{"cert_check_status": "valid", "expired": False, "ocsp_crl_status": "good"}]}}}
        if errors:
            submods[f"gpu_{i}"]["ear_nvidia_error_details"] = errors
    return {"ear_status": status, "eat_nonce": eat_nonce, "submods": submods, "ear_jwt": "eyJhbGciOiJub25lIn0.e30."}


def _prints(ear: dict, exit_status: int = 1) -> str:
    import json

    return f"print({json.dumps(ear)!r})\nsys.exit({exit_status})"


def test_verification_hands_nvidias_verifier_the_evidence_and_reads_its_result(tmp_path):
    import base64

    from racksdock_subnet.core.identity import gpu_id_from_cert_pem

    nonce = new_nonce_hex()
    bundle, leaves = _node(nonce)
    res = NvattestVerifier(binary=str(_fake_nvattest(tmp_path, _prints(_ear(nonce, leaves)))), expected_devices=2).verify(bundle, nonce)
    call = _call(tmp_path)
    assert call["args"][:6] == ["--format", "json", "attest-v2", "--evidence-source", "file", "--evidence-file"]
    assert call["args"][7:10] == ["--nonce", nonce, "--relying-party-policy"]
    # the evidence goes in as NVIDIA's verifier input: per GPU the same transcript and chain, base64url, bound to our nonce
    cmw = call["file"]
    assert set(cmw) == {"__cmwc_t", "nonce", "gpu_0", "gpu_1"} and cmw["nonce"] == ["application/octet-stream", _b64u(bytes.fromhex(nonce))]
    item = cmw["gpu_1"]
    assert item["nonce"] == cmw["nonce"] and item["evidence"] == ["application/vnd.nvidia.spdm-measurement-transcript", "EeAB"]
    pem = base64.urlsafe_b64decode(item["certificate"][1] + "=" * (-len(item["certificate"][1]) % 4))
    assert item["certificate"][0] == "application/vnd.nvidia.pem-cert-chain" and pem.count(b"BEGIN CERTIFICATE") == 2 and leaves[1].encode() in pem
    # identity proven, chip approved, and no firmware reference at NVIDIA: the node passes
    assert res.ok, res.errors
    assert res.chain_ok and res.nonce_ok and res.arch_ok and res.measurements_ok
    assert res.gpu_ids == [gpu_id_from_cert_pem(leaf) for leaf in leaves] and res.hwmodel == "GB110" and res.arch == "BLACKWELL"
    assert res.raw_claims["firmware_reference"]["gpu_0"].startswith("not compared: RIM fetch failed") and "ear_jwt" not in res.raw_claims
    # a reference that exists and matches is recorded as such
    ear = _ear(nonce, leaves, status="affirming", errors=None)
    res = NvattestVerifier(binary=str(_fake_nvattest(tmp_path, _prints(ear, 0))), expected_devices=2).verify(bundle, nonce)
    assert res.ok and res.raw_claims["firmware_reference"] == {"gpu_0": "matched", "gpu_1": "matched"}


def test_verification_fails_without_proof_of_identity_or_with_firmware_that_differs(tmp_path):
    nonce = new_nonce_hex()
    bundle, leaves = _node(nonce)

    def verdict(change=None, body: str | None = None, expected: int = 2, evidence: EvidenceBundle = bundle):
        ear = _ear(nonce, leaves)
        if change:
            change(ear["submods"]["gpu_1"])
        exe = _fake_nvattest(tmp_path, body if body is not None else _prints(ear))
        return NvattestVerifier(binary=str(exe), expected_devices=expected).verify(evidence, nonce)

    def evidence_claims(sub: dict) -> dict:
        return sub["ear_verifier_claims"]["ear_nvidia_evidence"]

    assert verdict().ok
    res = verdict(lambda s: evidence_claims(s).update(signature_verified=False))
    assert not res.ok and not res.chain_ok and "gpu 1: NVIDIA device signature not verified (RIM fetch failed" in res.errors[0]
    res = verdict(lambda s: evidence_claims(s).update(akpub=_akpub(leaves[0])))  # verified, but not the certificate our gpu_id comes from
    assert not res.ok and not res.chain_ok and "not the leaf certificate's key" in res.errors[0]
    for change in (lambda s: evidence_claims(s).update(nonce_match=False), lambda s: evidence_claims(s).pop("nonce_match"), lambda s: s.update(eat_nonce=_b64u(b"\0" * 32))):
        res = verdict(change)
        assert not res.ok and not res.nonce_ok and "expected nonce" in res.errors[0]
    res = verdict(lambda s: s.update(ear_attester_claims={"hwmodel": "GB100"}))  # a genuine NVIDIA GPU, but not a B300
    assert not res.ok and not res.arch_ok and "attested chip 'GB100' is not approved (GB110)" in res.errors[0]
    res = verdict(lambda s: s["ear_verifier_claims"].update(ear_nvidia_evidence_rim_cmp={"matched_env": [], "mismatched_env": [{"class": {"vendor": "NVIDIA"}}], "unmatched_env": []}))
    assert not res.ok and not res.measurements_ok and "firmware does not match NVIDIA's reference" in res.errors[0]
    assert res.raw_claims["firmware_reference"] == {"gpu_0": "not compared: " + NO_REFERENCE[0]["message"], "gpu_1": "mismatch"}
    # nvattest must answer for every GPU, and with a result
    ear = _ear(nonce, leaves[:1])
    res = verdict(body=_prints(ear))
    assert not res.ok and "gpu 1: no result from nvattest" in res.errors[0]
    res = verdict(body="sys.stderr.write('Rego policy does not compile\\n')\nsys.exit(2)")
    assert not res.ok and not res.chain_ok and "exit 2 without a result: Rego policy does not compile" in res.errors[0]
    res = verdict(body="print('not json')\nsys.exit(0)")
    assert not res.ok and "without a result" in res.errors[0]
    # one GPU presented twice, and a node of another size than the profile expects, never reach nvattest
    (tmp_path / "call.json").unlink()
    twice = bundle.model_copy(update={"devices": [bundle.devices[0], bundle.devices[0]]})
    res = verdict(evidence=twice)
    assert not res.ok and "more than once" in res.errors[0]
    res = verdict(expected=8)
    assert not res.ok and "expected 8 device identities, got 2" in res.errors[0]
    res = NvattestVerifier(binary=str(tmp_path / "nvattest"), expected_devices=2).verify(bundle, "00" * 32)
    assert not res.ok and "bundle nonce != expected nonce" in res.errors[0]
    assert not (tmp_path / "call.json").exists()
