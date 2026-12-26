"""`racksdock-validator audit` against a small stand-in platform: what it reads, what it prints, and what it calls a difference."""
import datetime as dt
import re
from dataclasses import asdict

import httpx
import pytest
from typer.testing import CliRunner

from racksdock_subnet.core.envelope import SignedEnvelope
from racksdock_subnet.core.keys import SigningKey
from racksdock_subnet.validator import cli, rules
from racksdock_subnet.validator import validator as validator_module
from racksdock_subnet.validator.audit import MATCH, MATCH_NO_ROUND, format_audit
from racksdock_subnet.validator.config import ValidatorConfig
from racksdock_subnet.validator.scorer import Params
from racksdock_subnet.validator.validator import Validator, rebuild_inputs, score_snapshot

START, END, TEMPO = "2026-12-08T13:42:00+00:00", "2026-12-08T14:03:00+00:00", 1260.0
VM, BOX, GONE = "sha256:" + "a1" * 32, "sha256:" + "b2" * 32, "sha256:" + "c3" * 32


class Platform:
    """The public endpoints an audit reads, with the snapshot built the way the real platform builds it (the same build_inputs
    over the same records) and signed. Tests then bend one thing and look at what the audit says."""

    def __init__(self):
        self.key = SigningKey.generate()
        node = {"status": "qualified", "qualified_at": "2026-12-08T13:00:00Z", "qualification": {"outcome": "pass"}, "critical_fault": False,
                "maintenance_until": None, "host_connected": True, "offline_since": None, "outages": [], "strikes": [], "canaries": {"total": 0, "passed": 0}}
        self.nodes = {
            VM: {**node, "miner_hotkey": "5CypdvKGaaaa", "perf": 0.9949, "registered_block": 10, "deployment": "vm"},
            BOX: {**node, "miner_hotkey": "5Da1fhitbbbb", "perf": 0.9975, "registered_block": 11, "deployment": "container"},
            GONE: {**node, "miner_hotkey": "5Da1fhitbbbb", "perf": 0.9949, "registered_block": 12, "deployment": "container", "host_connected": False,
                   "offline_since": "2026-12-08T09:00:00Z"},
        }
        self.hidden: set[str] = set()      # nodes the public listing leaves out
        self.payload = {"schema": "racksdock.scoring-snapshot.v1", "window_start": START, "window_end": END, "tempo_s": TEMPO, "utilization_7d": 0.0,
                        **rules.rules_fields(dt.datetime.fromisoformat(START))}
        self.payload["inputs"] = [asdict(i) for i in rebuild_inputs(self.public, self.payload)]
        res = score_snapshot(self.payload)
        self.rounds = [{"window_start": START, "window_end": END, "tempo_s": TEMPO, "scored": res.scored, "hotkey_weights": res.hotkey_weights, "burn": res.burn}]

    def public(self, path: str, params: dict) -> dict:
        if path == "/v1/nodes":
            return {"nodes": [{"node_id": n} for n in self.nodes if n not in self.hidden]}
        if m := re.fullmatch(r"/v1/nodes/(.+)/verification", path):
            return self.nodes[m.group(1)]
        if path == "/v1/leases":
            return {"leases": []}
        if path == "/v1/evidence":
            return {"records": []}
        raise KeyError(path)

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/platform/key":
            return httpx.Response(200, json={"platform_key": self.key.public.hex})
        if path == "/v1/scoring/snapshot":
            return httpx.Response(200, json={"envelope": SignedEnvelope.create("scoring_snapshot", self.payload, self.key).model_dump()})
        if path == "/v1/scoring/rounds":
            return httpx.Response(200, json={"rounds": self.rounds})
        return httpx.Response(200, json=self.public(path, dict(request.url.params)))


@pytest.fixture
def platform(monkeypatch):
    monkeypatch.setattr(rules, "SCHEDULE", rules.SCHEDULE[:1])  # the tests add their own next version where they need one
    return Platform()


@pytest.fixture
def run_audit(platform, tmp_path, monkeypatch):
    """Run the real command; the validator it builds talks to the stand-in platform."""

    class Wired(Validator):
        def __init__(self, cfg):
            super().__init__(ValidatorConfig(platform_url="https://platform.example", state_dir=tmp_path / "state", chain_kind="mock",
                                             chain_file=tmp_path / "chain.json", tempo_s=TEMPO))
            self.c = httpx.AsyncClient(transport=httpx.MockTransport(platform.handle), base_url="https://platform.example")

    monkeypatch.setattr(validator_module, "Validator", Wired)
    return lambda: CliRunner().invoke(cli.app, ["audit"])


def _row(output: str, first: str) -> list[str]:
    """The cells of the first table line that starts with `first`."""
    line = next(ln for ln in output.splitlines() if ln.strip().startswith(first))
    return re.split(r"\s{2,}", line.strip())


def test_an_honest_platform_is_shown_in_full_and_passes(run_audit):
    res = run_audit()
    out = res.output
    assert res.exit_code == 0, out
    assert "address      https://platform.example" in out and "(snapshot signature valid)" in out
    assert "window       2026-12-08 13:42:00 -> 2026-12-08 14:03:00 UTC  (1260 s = 21 min)" in out
    assert _row(out, "rules  ") == ["rules", "version 1"] and "next rules" not in out
    assert "read from the public endpoints: 3 nodes, 0 leases, 0 evidence records (canary 0, inrental 0, probe 0)" in out
    # every node, with the values that were compared
    assert _row(out, "a1a1a1a1a1a1  5CypdvKG  vm") == ["a1a1a1a1a1a1", "5CypdvKG", "vm", "0.0", "21.0", "0.0", "0.0", "0.9949", "0.00", "same"]
    assert _row(out, "c3c3c3c3c3c3  5Da1fhit")[-1] == "same" and "3 nodes compared, 16 values each: no difference" in out
    # every score, and why a node has none
    assert _row(out, "a1a1a1a1a1a1  passed") == ["a1a1a1a1a1a1", "passed", "1.000", "0.949", "0.000", "1.0", "0.689800"]
    assert _row(out, "b2b2b2b2b2b2  passed")[-2:] == ["0.5", "0.347500"]
    assert "c3c3c3c3c3c3  not scored: no attested availability in the window" in out
    # our weights next to the platform's
    assert _row(out, "5CypdvKG  0.") == ["5CypdvKG", "0.66499566", "0.66499566", "same"] and _row(out, "burn")[-1] == "same"
    assert "nodes scored: ours 2, platform 2 (the same nodes)" in out
    assert out.rstrip().endswith(f"Result: {MATCH}") and "DIFF" not in out


def test_a_value_the_public_records_do_not_support_is_named(platform, run_audit):
    """The platform signs a snapshot that gives one node a better performance than its public verification page shows."""
    next(i for i in platform.payload["inputs"] if i["node_id"] == BOX)["perf"] = 1.0
    res = run_audit()
    assert res.exit_code == 1
    assert _row(res.output, "b2b2b2b2b2b2  5Da1fhit")[-1] == "DIFF: perf" and _row(res.output, "a1a1a1a1a1a1  5CypdvKG")[-1] == "same"
    assert "3 nodes compared, 16 values each: 1 difference" in res.output and "DIFF sha256:b2b2b2b2b perf: snapshot=1.0 public=0.9975" in res.output
    assert res.output.rstrip().endswith("Result: 2 differences found (the DIFF lines above)")  # the value, and the weights it moves


def _with_version_2_from(monkeypatch, starts_at: str) -> None:
    v2 = rules.Rules(version=2, params=Params(w_a=0.4, w_r=0.4), change="rented time counts more", starts_at=dt.datetime.fromisoformat(starts_at))
    monkeypatch.setattr(rules, "SCHEDULE", (*rules.SCHEDULE, v2))


def test_the_rules_in_force_and_the_next_ones_are_shown(platform, run_audit, monkeypatch):
    _with_version_2_from(monkeypatch, "2026-12-12T00:00:00+00:00")
    platform.payload.update(rules.rules_fields(dt.datetime.fromisoformat(START)))
    res = run_audit()
    assert res.exit_code == 0 and _row(res.output, "rules  ") == ["rules", "version 1"]
    assert _row(res.output, "next rules") == ["next rules", "version 2 from 2026-12-12 00:00:00 UTC: rented time counts more"]
    assert "this software does not have it yet" not in res.output


def test_an_auditor_without_the_next_rules_is_told_to_update(platform, run_audit):
    platform.payload["next_rules"] = {"version": 2, "starts_at": "2026-12-12T00:00:00+00:00", "change": "rented time counts more"}
    res = run_audit()
    assert res.exit_code == 0 and "this software does not have it yet: update racksdock-subnet before then" in res.output


def test_a_platform_that_keeps_old_rules_after_the_start_date_is_a_difference(platform, run_audit, monkeypatch):
    """The published schedule has version 2 from noon; the platform still built the afternoon's snapshot with version 1."""
    _with_version_2_from(monkeypatch, "2026-12-08T12:00:00+00:00")
    res = run_audit()
    assert res.exit_code == 1 and _row(res.output, "rules  ") == ["rules", "version 1"]
    assert "DIFF rules: the snapshot was built with version 1, and the published schedule has version 2 for this window" in res.output
    assert res.output.rstrip().endswith("Result: 1 difference found (the DIFF lines above)")


def test_rules_this_software_does_not_have_end_the_audit_with_the_reason(platform, run_audit):
    platform.payload["rules_version"] = 7
    res = run_audit()
    assert res.exit_code == 1 and "The audit cannot run: the platform scored this window with rules version 7" in res.output
    assert "update racksdock-subnet" in res.output and "Traceback" not in res.output and "Result:" not in res.output


def test_a_node_the_public_listing_does_not_have_is_named(platform, run_audit):
    platform.hidden.add(GONE)
    res = run_audit()
    assert res.exit_code == 1 and _row(res.output, "c3c3c3c3c3c3  5Da1fhit")[-1] == "DIFF: only in the snapshot"
    assert "2 nodes compared, 16 values each: 1 difference" in res.output and f"DIFF {GONE}: only in snapshot" in res.output


def test_weights_the_platform_recorded_differently_are_named(platform, run_audit):
    platform.rounds[0]["hotkey_weights"] = {"5CypdvKGaaaa": 0.5, "5Da1fhitbbbb": 0.5}
    res = run_audit()
    assert res.exit_code == 1 and "3 nodes compared, 16 values each: no difference" in res.output
    assert _row(res.output, "5CypdvKG  0.") == ["5CypdvKG", "0.66499566", "0.50000000", "DIFF"]
    assert f"DIFF platform round for {END}" in res.output and res.output.rstrip().endswith("Result: 1 difference found (the DIFF lines above)")


@pytest.mark.parametrize(("rounds", "why"), [
    ([], "the platform has no round for this window"),
    ([{"window_start": "2026-12-08T13:58:00+00:00", "window_end": END, "tempo_s": 300.0, "scored": [], "hotkey_weights": {"5CypdvKGaaaa": 1.0}, "burn": 0.0}],
     "the platform's round for this window end was recorded for another tempo (300 s)"),
])
def test_weights_are_not_called_matching_when_there_was_no_round_to_compare(platform, run_audit, rounds, why):
    """The platform keeps one round per window end. With none for this window, or one another tempo recorded first, the audit
    says the weights were not compared; it used to print "weights match" all the same."""
    platform.rounds = rounds
    res = run_audit()
    assert res.exit_code == 0 and f"not compared: {why}" in res.output
    assert res.output.rstrip().endswith(f"Result: {MATCH_NO_ROUND}") and "weights match" not in res.output
    assert _row(res.output, "5CypdvKG  0.") == ["5CypdvKG", "0.66499566"]  # our weights are still shown


def test_a_round_far_down_the_platforms_list_is_still_found(platform, run_audit):
    """Several tempos share the list of rounds: the one for this window can be far from the top."""
    newer = [{"window_start": START, "window_end": (dt.datetime.fromisoformat(END) + dt.timedelta(minutes=5 * k)).isoformat(), "tempo_s": 300.0,
              "scored": [], "hotkey_weights": {}, "burn": 1.0} for k in range(1, 40)]
    platform.rounds = newer[::-1] + platform.rounds
    res = run_audit()
    assert res.exit_code == 0 and res.output.rstrip().endswith(f"Result: {MATCH}")


def test_the_report_object_carries_what_the_text_shows(platform, tmp_path):
    import asyncio

    v = Validator(ValidatorConfig(platform_url="https://platform.example", state_dir=tmp_path / "state", chain_kind="mock", chain_file=tmp_path / "chain.json", tempo_s=TEMPO))
    v.c = httpx.AsyncClient(transport=httpx.MockTransport(platform.handle), base_url="https://platform.example")
    report = asyncio.run(v.audit_report())
    assert report.diffs == [] and report.verdict == MATCH and report.platform_key == platform.key.public.hex
    assert report.records == {"nodes": 3, "leases": 0, "canary": 0, "inrental": 0, "probe": 0} and len(report.rebuilt_inputs) == 3
    assert format_audit(report).splitlines()[0] == "RacksDock validator audit"
    assert asyncio.run(v.audit()) == []


def test_the_maintenance_minutes_are_rebuilt_from_the_public_announcements(run_audit, platform, monkeypatch):
    """Version 2 in force: the node's page lists its announcements, so an auditor counts the same minutes; one the page does not have is named."""
    v2 = rules.Rules(version=2, params=Params(maintenance_hours=4, maintenance_hours_30d=8, maintenance_notice_hours=24), change="limits",
                     starts_at=dt.datetime(2026, 12, 1, tzinfo=dt.UTC))
    monkeypatch.setattr(rules, "SCHEDULE", (rules.SCHEDULE[0], v2))
    platform.nodes[VM].update(outages=[{"started_at": "2026-12-08T13:50:00Z", "ended_at": "2026-12-08T14:00:00Z"}],
                              maintenance=[{"starts_at": "2026-12-08T13:52:00Z", "ends_at": "2026-12-08T15:00:00Z", "announced_at": "2026-12-07T10:00:00Z"}])
    platform.payload.update(rules.rules_fields(dt.datetime.fromisoformat(START)))
    platform.payload["inputs"] = [asdict(i) for i in rebuild_inputs(platform.public, platform.payload)]
    platform.rounds[0]["hotkey_weights"] = score_snapshot(platform.payload).hotkey_weights
    res = run_audit()
    assert res.exit_code == 0 and _row(res.output, "rules  ")[1].startswith("version 2")
    assert _row(res.output, "a1a1a1a1a1a1  5CypdvKG  vm")[3:7] == ["0.0", "11.0", "10.0", "8.0"]
    platform.nodes[VM]["maintenance"] = []
    res = run_audit()
    assert res.exit_code == 1 and _row(res.output, "a1a1a1a1a1a1  5CypdvKG  vm")[-1] == "DIFF: minutes_maintenance"
