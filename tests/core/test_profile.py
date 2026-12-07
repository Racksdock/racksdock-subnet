"""The hardware profile (b300x8) and the deployment tiers."""
import pytest

from racksdock_subnet.core import profile, specdata
from racksdock_subnet.core.identity import node_id_from_gpu_ids
from racksdock_subnet.core.nonce import new_nonce_hex
from racksdock_subnet.verifier.collectors import SimulatedCollector
from racksdock_subnet.verifier.devca import DevCA
from racksdock_subnet.verifier.sku import check_sku
from racksdock_subnet.verifier.verifiers import SimVerifier


def test_b300x8_is_the_only_profile_and_the_default():
    assert profile.available() == ["b300x8"]
    p = profile.current()
    assert p.name == "b300x8" and p.gpu_count == 8 and p.gpu_model == "B300" and p.instance_type == "B300x8" and p.interconnect == "nvlink"
    assert all(p.enabled(f"Q{i}") for i in range(2, 16)) and not p.enabled("Q99")
    assert p.dcgm_level == 3 and p.reference_set == "ref_b300_v1" and p.sim_reference_set == "ref_dev_v0"
    assert set(specdata.reference_set(p.reference_set)["values"]) == set(specdata.reference_set(p.sim_reference_set)["values"])


def test_identity_attestation_and_sku_follow_the_profile(tmp_path):
    ca = DevCA.create(tmp_path / "ca")
    nd = ca.issue_node(tmp_path / "node")  # count and pci id follow the profile
    c = SimulatedCollector(ca, nd)
    inv = c.inventory()
    assert len(inv) == 8 and {g.pci_device_id for g in inv} == {"10de:b300"}
    assert check_sku(inv, dev_mode=True)[0] and not check_sku(inv, dev_mode=False)[0]  # the simulated SKU counts only in dev trust mode
    n = new_nonce_hex()
    res = SimVerifier(ca).verify(c.collect(n), n)
    assert res.ok and len(res.gpu_ids) == 8
    assert node_id_from_gpu_ids(res.gpu_ids).startswith("sha256:")
    with pytest.raises(ValueError):
        node_id_from_gpu_ids(res.gpu_ids, expected=4)
    # a bundle with another device count is rejected
    nd1 = ca.issue_node(tmp_path / "node1", count=1)
    res1 = SimVerifier(ca).verify(SimulatedCollector(ca, nd1).collect(n), n)
    assert not res1.ok and any("expected 8 devices" in e for e in res1.errors)


def test_profile_get_and_deployment_tiers(monkeypatch):
    from racksdock_subnet.core import profile as pr
    from racksdock_subnet.core.specdata import approved_gpu_entries

    monkeypatch.setenv(pr.PROFILE_ENV, "b300x8")
    assert pr.get("b300x8").gpu_count == 8
    assert pr.get(None).name == "b300x8" and pr.get("no-such-profile").name == "b300x8"  # unknown/empty -> environment default
    assert pr.deployment_factor("vm") == 1.0 and pr.deployment_factor("container") == 0.5 and pr.deployment_factor("static") == 0.5 and pr.deployment_factor(None) == 1.0
    assert {e["pci_device_id"] for e in approved_gpu_entries(dev_mode=True)} == {"10de:3182", "10de:b300"}
    assert {e["pci_device_id"] for e in approved_gpu_entries(dev_mode=False)} == {"10de:3182"}  # only the real B300 outside dev trust mode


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
