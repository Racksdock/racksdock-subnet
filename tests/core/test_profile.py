"""The hardware profile (b300x8) and the deployment tiers."""
import pytest

from racksdock_subnet.core import profile, specdata
from racksdock_subnet.core.identity import node_id_from_gpu_ids
from racksdock_subnet.verifier.inventory import GpuInventory
from racksdock_subnet.verifier.sku import check_sku


def test_b300x8_is_the_only_profile_and_the_default():
    assert profile.available() == ["b300x8"]
    p = profile.current()
    assert p.name == "b300x8" and p.gpu_count == 8 and p.gpu_model == "B300" and p.instance_type == "B300x8" and p.interconnect == "nvlink"
    assert all(p.enabled(f"Q{i}") for i in range(2, 16)) and not p.enabled("Q99")
    assert p.dcgm_level == 3 and p.reference_set == "ref_b300_v1"
    assert specdata.reference_set(p.reference_set)["values"]["power_profile.limit_w"] == 1100


def test_identity_and_sku_follow_the_profile():
    def inventory(n):
        return [GpuInventory(index=i, name="NVIDIA B300", serial=f"16500012{i:02d}", pci_device_id="10de:3182", board_part="692-2G540-0216-000", vbios="97.10.3A.00.01",
                             memory_total_mib=275 * 1024, power_limit_w=1100.0) for i in range(n)]

    assert check_sku(inventory(8))[0]
    ok, errors, _ = check_sku(inventory(7))  # another device count is rejected
    assert not ok and "expected 8 GPUs" in errors[0]
    gpu_ids = [f"sha256:{i:064x}" for i in range(8)]
    assert node_id_from_gpu_ids(gpu_ids).startswith("sha256:")
    with pytest.raises(ValueError):
        node_id_from_gpu_ids(gpu_ids, expected=4)


def test_profile_get_and_deployment_tiers(monkeypatch):
    from racksdock_subnet.core import profile as pr
    from racksdock_subnet.core.specdata import approved_gpu_entries

    monkeypatch.setenv(pr.PROFILE_ENV, "b300x8")
    assert pr.get("b300x8").gpu_count == 8
    assert pr.get(None).name == "b300x8" and pr.get("no-such-profile").name == "b300x8"  # unknown/empty -> environment default
    assert pr.deployment_factor("vm") == 1.0 and pr.deployment_factor("container") == 0.5 and pr.deployment_factor("static") == 0.5 and pr.deployment_factor(None) == 1.0
    assert {e["pci_device_id"] for e in approved_gpu_entries()} == {"10de:3182"}  # the real B300 and nothing else


def test_scorer_halves_container_and_static_tiers():
    import datetime as dt

    from racksdock_subnet.validator.scorer import NodeInputs, Params, score_tempo

    def node(nid, dep):
        return NodeInputs(node_id=nid, hotkey=f"hk-{nid}", qualified_at=dt.datetime.now(dt.UTC).isoformat(), qualification_outcome="pass", perf=1.0, last_attestation_ok=True, critical_fault=False,
                          duplicate_dispute=False, minutes_rented=72, minutes_available=0, minutes_failed=0, minutes_maintenance=0, strikes=0, canary_pass_rate_30d=1.0,
                          registered_block=1, deployment=dep)

    res = score_tempo([node("vm", "vm"), node("ct", "container"), node("st", "static")], dt.datetime.now(dt.UTC), 72, Params())
    assert res.scores["ct"] == res.scores["st"] and abs(res.scores["vm"] - 2 * res.scores["ct"]) < 1e-6
    assert res.details["ct"]["tier_factor"] == 0.5 and res.details["vm"]["tier"] == "vm"
