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
                   f"if '--gpu-evidence-file' in args:\n    rec['file'] = json.load(open(args[args.index('--gpu-evidence-file') + 1]))\n"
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


def _bundle(nonce: str, b64: str, n: int = 2) -> EvidenceBundle:
    from racksdock_subnet.core.schemas import DeviceEvidence

    return EvidenceBundle(nonce=nonce, collector="nvattest",
                          devices=[DeviceEvidence(arch="BLACKWELL", nonce=nonce, evidence="EeAB", certificate=b64, index=i) for i in range(n)])


def test_verification_hands_nvattest_the_evidence_array_and_reads_its_verdict(tmp_path):
    b64, leaf_pem = _device_chain_b64()
    nonce = new_nonce_hex()
    claims = {"x-nvidia-device-type": "gpu", "x-nvidia-gpu-arch-check": True, "measres": "success", "x-nvidia-gpu-attestation-report-nonce-match": True,
              "eat_nonce": nonce, "hwmodel": "GB100 A01 GSP BROM", "secboot": True, "dbgstat": "disabled"}
    exe = _fake_nvattest(tmp_path, f"print(json.dumps({{'result_code': 0, 'result_message': 'Ok', 'claims': [{claims!r}] * 2, 'detached_eat': []}}))")
    res = NvattestVerifier(binary=str(exe), expected_devices=2).verify(_bundle(nonce, b64), nonce)
    call = _call(tmp_path)
    assert call["args"][:4] == ["--format", "json", "attest", "--device"] and call["args"][-4:] == ["--nonce", nonce, "--verifier", "local"]
    # nvattest's file source reads the array itself, not the {"evidences": [...]} wrapper that collect-evidence prints
    assert isinstance(call["file"], list) and len(call["file"]) == 2 and set(call["file"][0]) == {"arch", "nonce", "evidence", "certificate"}
    from racksdock_subnet.core.identity import gpu_id_from_cert_pem

    assert res.ok, res.errors
    assert res.gpu_ids == [gpu_id_from_cert_pem(leaf_pem)] * 2 and res.hwmodel == "GB100 A01 GSP BROM" and res.arch == "BLACKWELL"


def test_verification_fails_on_nvattests_result_code_a_bad_claim_or_another_nonce(tmp_path):
    b64, _ = _device_chain_b64()
    nonce = new_nonce_hex()
    good = {"x-nvidia-gpu-arch-check": True, "measres": "success", "x-nvidia-gpu-attestation-report-nonce-match": True, "eat_nonce": nonce}

    def verdict(body: str):
        return NvattestVerifier(binary=str(_fake_nvattest(tmp_path, body)), expected_devices=2).verify(_bundle(nonce, b64), nonce)

    # the appraisal failed: nvattest exits with its result code and names it in the JSON
    res = verdict("print(json.dumps({'result_code': 3, 'result_message': 'Overall result false', 'claims': [], 'detached_eat': {}}))\nsys.exit(3)")
    assert not res.ok and not res.chain_ok and "Overall result false" in res.errors[0]
    # a result code that is a multiple of 256 leaves a zero exit status: the JSON code still fails it
    res = verdict("print(json.dumps({'result_code': 512, 'result_message': 'some error', 'claims': None, 'detached_eat': {}}))")
    assert not res.ok and "result 512" in res.errors[0]
    for bad in ({"measres": "fail"}, {"x-nvidia-gpu-arch-check": False}, {"x-nvidia-gpu-attestation-report-nonce-match": False}, {"eat_nonce": "00" * 32}):
        res = verdict(f"print(json.dumps({{'result_code': 0, 'result_message': 'Ok', 'claims': [{ {**good, **bad}!r}] * 2, 'detached_eat': []}}))")
        assert not res.ok, bad
    # success without claims is not a verdict
    res = verdict("print(json.dumps({'result_code': 0, 'result_message': 'Ok'}))")
    assert not res.ok and "no claims" in res.errors[0]
    # the right verdict for evidence of a different size than the profile expects
    res = NvattestVerifier(binary=str(_fake_nvattest(tmp_path, f"print(json.dumps({{'result_code': 0, 'result_message': 'Ok', 'claims': [{good!r}], 'detached_eat': []}}))")),
                           expected_devices=8).verify(_bundle(nonce, b64), nonce)
    assert not res.ok and "expected 8 device identities, got 2" in res.errors[0]
