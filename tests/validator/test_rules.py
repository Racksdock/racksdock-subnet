"""The scoring rules have versions with start dates: every validator switches in the same window, and a published version never changes."""
import asyncio
import datetime as dt
import json
import logging
from dataclasses import FrozenInstanceError, asdict
from pathlib import Path

import pytest

from racksdock_subnet.validator import rules
from racksdock_subnet.validator.config import ValidatorConfig
from racksdock_subnet.validator.scorer import Params
from racksdock_subnet.validator.snapshot import build_inputs
from racksdock_subnet.validator.validator import Validator, score_snapshot

VECTORS = Path(__file__).parent / "vectors"
SWITCH = dt.datetime(2027, 1, 10, tzinfo=dt.UTC)
# a made-up second version for these tests: a rented server counts for much more, and strikes fade in 10 days
V2 = rules.Rules(version=2, params=Params(w_a=0.1, w_p=0.1, w_r=0.8, strike_decay_days=10), change="rented time counts more", starts_at=SWITCH)


@pytest.fixture
def two_versions(monkeypatch):
    monkeypatch.setattr(rules, "SCHEDULE", (rules.SCHEDULE[0], V2))


@pytest.fixture
def one_version(monkeypatch):
    """Software from before version 2 was published."""
    monkeypatch.setattr(rules, "SCHEDULE", rules.SCHEDULE[:1])


def node(node_id, hotkey, rented, available):
    return {"node_id": node_id, "hotkey": hotkey, "qualified_at": "2027-01-01T00:00:00Z", "qualification_outcome": "pass", "perf": 1.0, "last_attestation_ok": True,
            "critical_fault": False, "duplicate_dispute": False, "minutes_rented": rented, "minutes_available": available, "minutes_failed": 0.0,
            "minutes_maintenance": 0.0, "strikes": 0.0, "canary_pass_rate_30d": 1.0, "registered_block": 10, "deployment": "vm"}


def snapshot(start: dt.datetime, minutes: int = 72, **fields) -> dict:
    """A snapshot the way the platform builds it: the rules named are the ones in force when the window starts."""
    return {"schema": "racksdock.scoring-snapshot.v1", "window_start": start.isoformat(), "window_end": (start + dt.timedelta(minutes=minutes)).isoformat(),
            "tempo_s": minutes * 60.0, "utilization_7d": 0.0, **rules.rules_fields(start),
            "inputs": [node("sha256:rented", "5Fm1", float(minutes), 0.0), node("sha256:idle", "5Fm2", 0.0, float(minutes))], **fields}


def test_the_schedule_is_in_order_and_every_later_version_has_a_start_date():
    assert [r.version for r in rules.SCHEDULE] == list(range(1, len(rules.SCHEDULE) + 1))
    first, later = rules.SCHEDULE[0], rules.SCHEDULE[1:]
    assert first.starts_at is None and first.params == Params()  # the defaults are version 1
    assert all(r.starts_at is not None and r.starts_at.utcoffset() == dt.timedelta(0) for r in later)
    assert [r.starts_at for r in later] == sorted({r.starts_at for r in later})
    assert all(r.change for r in rules.SCHEDULE)
    assert {p.name for p in VECTORS.glob("rules_v*.json")} == {f"rules_v{r.version}.json" for r in rules.SCHEDULE}, "one vector file per version"


@pytest.mark.parametrize("published", rules.SCHEDULE, ids=lambda r: f"v{r.version}")
def test_a_published_version_still_gives_the_published_results(published):
    """Test vectors every implementation of the scorer must reproduce. Never regenerate one: a change of the rules is a new version."""
    vec = json.loads((VECTORS / f"rules_v{published.version}.json").read_text())
    assert vec["rules_version"] == published.version
    assert {k: asdict(published.params)[k] for k in vec["params"]} == vec["params"]
    for case in vec["cases"]:
        r = score_snapshot(case["snapshot"])
        got = {"scores": r.scores, "scored": r.scored, "hotkey_weights": r.hotkey_weights, "burn": r.burn}
        assert json.loads(json.dumps(got)) == case["result"], case["name"]


def test_rules_cannot_be_changed_at_run_time():
    with pytest.raises(FrozenInstanceError):
        rules.SCHEDULE[0].params.w_a = 0.9


def test_new_rules_count_from_the_first_window_that_starts_at_the_start_date(two_versions):
    """A window that began before the date is still scored with the old version, even when it ends after it."""
    second = dt.timedelta(seconds=1)
    assert [rules.rules_at(t).version for t in (dt.datetime(2026, 10, 1, tzinfo=dt.UTC), SWITCH - second, SWITCH, SWITCH + dt.timedelta(days=99))] == [1, 1, 2, 2]
    last_old, first_new = snapshot(SWITCH - dt.timedelta(minutes=30)), snapshot(SWITCH)
    assert last_old["rules_version"] == 1 and dt.datetime.fromisoformat(last_old["window_end"]) > SWITCH
    old, new = score_snapshot(last_old), score_snapshot(first_new)
    assert old.scores == {"sha256:rented": 1.0, "sha256:idle": 0.7}
    assert new.scores == {"sha256:rented": 1.0, "sha256:idle": 0.2}


def test_the_platform_announces_a_version_until_it_starts(two_versions):
    before, after = rules.rules_fields(SWITCH - dt.timedelta(days=3)), rules.rules_fields(SWITCH)
    assert before == {"rules_version": 1, "next_rules": {"version": 2, "starts_at": "2027-01-10T00:00:00+00:00", "change": "rented time counts more"}}
    assert after == {"rules_version": 2, "next_rules": None}
    json.dumps(before)  # it goes into the signed snapshot


def test_a_snapshot_that_names_no_version_is_version_1(two_versions):
    """A platform older than the versions does not write the field, whatever the date is. Its inputs were counted with version 1."""
    late = snapshot(SWITCH + dt.timedelta(days=1))
    del late["rules_version"], late["next_rules"]
    assert rules.rules_of(late).version == 1 and score_snapshot(late).scores["sha256:idle"] == 0.7
    assert rules.schedule_difference(late) == "rules: the snapshot was built with version 1, and the published schedule has version 2 for this window"


def test_the_rules_also_decide_how_the_inputs_are_counted():
    """Half of a strike's 10 days are over under V2, a sixth of its 30 days under version 1."""
    end = dt.datetime(2027, 1, 20, tzinfo=dt.UTC)
    start = end - dt.timedelta(minutes=72)
    nodes = [{"node_id": "n1", "miner_hotkey": "5Fm1", "status": "qualified", "qualification": {"outcome": "pass"}, "perf": 1.0}]
    struck = {"n1": {"strikes": [{"at": "2027-01-15T00:00:00Z", "weight": 1.0}]}}
    (v1,), (v2,) = (build_inputs(nodes, [], [], struck, start, end, "", p) for p in (rules.SCHEDULE[0].params, V2.params))
    assert v1.strikes == pytest.approx(25 / 30) and v2.strikes == pytest.approx(5 / 10)
    assert build_inputs(nodes, [], [], struck, start, end, "") == [v1]  # a caller that names no rules gets version 1


def _validator(tmp_path, payload) -> Validator:
    """A validator that runs one round over this snapshot and stops."""
    v = Validator(ValidatorConfig(state_dir=tmp_path / "state", chain_kind="mock", chain_file=tmp_path / "chain.json", hotkey="5Gval", tempo_s=4320))
    for hotkey, is_validator in (("5Gval", True), ("5Fm1", False), ("5Fm2", False)):
        v.chain.register(hotkey, is_validator=is_validator)

    async def once():
        v.stop()
        return payload

    v.fetch_snapshot = once
    return v


def _weights(v: Validator) -> dict[str, float]:
    hotkeys = {n.uid: n.hotkey for n in v.chain.neurons()}
    return {hotkeys[uid]: round(w, 4) for uid, w in v.chain.weights_of("5Gval").items()}


def test_validators_with_the_new_version_all_switch_in_the_same_window(two_versions, tmp_path, caplog):
    payload = snapshot(SWITCH)
    for name in ("one", "two"):
        v = _validator(tmp_path / name, payload)
        with caplog.at_level(logging.INFO):
            asyncio.run(v.run())
        assert _weights(v) == {"5Fm1": 0.8333, "5Fm2": 0.1667}  # 1.0 against 0.2
        assert json.loads((tmp_path / name / "state" / "last_scoring.json").read_text())["rules_version"] == 2
    assert "has scoring rules up to version 2" in caplog.text and "rules version 2" in caplog.text and "WARNING" not in caplog.text


def test_a_validator_without_the_new_version_is_warned_before_the_start_date(one_version, tmp_path, caplog):
    """This software has version 1 only. While version 1 is in force it keeps setting weights, and every round says what is coming."""
    coming = {"version": 2, "starts_at": SWITCH.isoformat(), "change": "rented time counts more"}
    v = _validator(tmp_path, snapshot(SWITCH - dt.timedelta(days=1), next_rules=coming))
    with caplog.at_level(logging.INFO):
        asyncio.run(v.run())
    assert "WARNING" in caplog.text and "scoring rules version 2 start at 2027-01-10T00:00:00+00:00" in caplog.text and "update racksdock-subnet before then" in caplog.text
    assert _weights(v) == {"5Fm1": 0.5882, "5Fm2": 0.4118}  # 1.0 against 0.7


def test_a_validator_without_the_new_version_sets_no_weights_after_the_start_date(one_version, tmp_path, caplog):
    """Weights from old rules would differ from everybody else's. It sets none, and the log says what to do."""
    v = _validator(tmp_path, snapshot(SWITCH, rules_version=2))
    with caplog.at_level(logging.INFO):
        asyncio.run(v.run())
    assert "scoring failed: the platform scored this window with rules version 2, and this software has only up to version 1: update racksdock-subnet" in caplog.text
    assert "weights set" not in caplog.text and v.chain.weights_of("5Gval") == {} and not (tmp_path / "state" / "last_scoring.json").exists()


def test_a_platform_that_does_not_follow_the_schedule_is_named_in_the_log(two_versions, tmp_path, caplog):
    """The inputs were counted with the version the snapshot names, so every validator scores with that one; the log says it is not the published one."""
    v = _validator(tmp_path, snapshot(SWITCH + dt.timedelta(days=2), rules_version=1))
    with caplog.at_level(logging.INFO):
        asyncio.run(v.run())
    assert "the snapshot was built with version 1, and the published schedule has version 2 for this window" in caplog.text
    assert _weights(v) == {"5Fm1": 0.5882, "5Fm2": 0.4118}


def test_verifying_and_scoring_in_one_process_follows_the_same_schedule(two_versions, tmp_path, monkeypatch):
    from racksdock_subnet.validator.neuron import Verifier

    monkeypatch.setenv("RACKSDOCK_TRUST_MODE", "prod")
    v = Verifier(ValidatorConfig(state_dir=tmp_path / "state", chain_kind="mock", chain_file=tmp_path / "chain.json", hotkey="5Gval", tempo_s=4320))
    v.chain.register("5Gval", is_validator=True)
    v.chain.register("5Fm1")
    published = []

    async def nodes():
        return [{"node_id": "n1", "miner_hotkey": "5Fm1", "status": "qualified", "qualified_at": "2027-01-09T23:00:00Z", "qualification": {"outcome": "pass"}, "perf": 1.0}]

    async def nothing(**_):
        return []

    async def verification(_):
        return {}

    async def publish(kind, payload):
        published.append((kind, payload["rules_version"]))

    v.platform.nodes, v.platform.leases, v.platform.evidence, v.platform.node_verification, v.platform.publish = nodes, nothing, nothing, verification, publish
    window = dt.timedelta(minutes=72)
    assert asyncio.run(v.score_and_set_weights(SWITCH, tempo_s=4320)).scores == {"n1": 0.7}  # this window ends at the start date
    assert asyncio.run(v.score_and_set_weights(SWITCH + window, tempo_s=4320)).scores == {"n1": 0.2}
    assert published == [("scoring", 1), ("scoring", 2)]


@pytest.mark.parametrize("announcement", [None, {}, "soon", {"version": "2"}, {"version": 1, "starts_at": "x"}])
def test_an_announcement_can_never_stop_the_scoring(announcement):
    assert rules.update_notice({"next_rules": announcement}) is None and rules.update_notice({}) is None
