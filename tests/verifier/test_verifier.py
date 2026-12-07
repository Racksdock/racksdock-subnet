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
