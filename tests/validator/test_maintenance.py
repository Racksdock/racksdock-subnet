"""Rules version 2: only the offline minutes of an allowed maintenance are excused. Version 1 excused the whole window, with no end."""
import datetime as dt
import json
from dataclasses import replace
from pathlib import Path

import pytest

from racksdock_subnet.validator import rules
from racksdock_subnet.validator.maintenance import Announcement, refusal
from racksdock_subnet.validator.scorer import score_tempo
from racksdock_subnet.validator.snapshot import build_inputs

V1, V2 = rules.SCHEDULE[0].params, rules.SCHEDULE[1].params
VECTORS = json.loads((Path(__file__).parent / "vectors" / "rules_v2.json").read_text())
NOON = dt.datetime(2027, 1, 20, 12, tzinfo=dt.UTC)


def h(hours: float) -> dt.datetime:
    return NOON + dt.timedelta(hours=hours)


def announced(start: float, end: float, at: float) -> Announcement:
    return Announcement(h(start), h(end), h(at))


@pytest.mark.parametrize("case", VECTORS["maintenance"], ids=lambda c: c["name"])
def test_excused_minutes_match_the_published_vectors(case):
    """Never edit a published case: a change of the rules is a new version."""
    start, end = (dt.datetime.fromisoformat(case[k]) for k in ("window_start", "window_end"))
    (got,) = build_inputs([case["node"]], case["leases"], [], {}, start, end, "", V2)
    assert (got.minutes_maintenance, got.minutes_available, got.minutes_rented) == pytest.approx(
        (case["minutes_maintenance"], case["minutes_available"], case["minutes_rented"]))


def test_the_limits_are_the_published_ones():
    assert (V2.maintenance_hours, V2.maintenance_hours_30d, V2.maintenance_notice_hours) == (4, 8, 24)
    assert replace(V2, maintenance_hours=None, maintenance_hours_30d=None, maintenance_notice_hours=None) == V1  # nothing else changes


def test_length_and_notice():
    assert refusal(announced(24, 28, 0), [], V2) is None  # exactly 4 hours, exactly 24 hours before
    assert "4.5 h long, and the limit is 4 h" in refusal(announced(24, 28.5, 0), [], V2)
    assert "the earliest start is 2027-01-21T12:00:00Z" in refusal(announced(23.9, 25, 0), [], V2)
    assert refusal(announced(-5, 9999, 0), [], V1) is None  # version 1 has no limits


def test_eight_hours_in_any_30_days():
    first, second = announced(24, 28, 0), announced(72, 76, 40)
    assert refusal(second, [first, second], V2) is None
    third = announced(200, 201, 100)
    assert refusal(third, [first, second, third], V2) == "the limit is 8 h of maintenance in 30 days: 8 h are used, and this one is 1 h long"
    month = 30 * 24
    assert refusal(announced(24 + month, 25 + month, 600), [first, second], V2) is None  # the first hour of the first one is now 30 days ago
    assert "8 h are used" in refusal(announced(22 + month, 24 + month, 600), [first, second], V2)


def test_an_announcement_outside_the_limits_uses_up_no_hours():
    """One from before version 2, without any limit, does not block the maintenance after it."""
    old = announced(-100, -80, -101)
    assert refusal(announced(24, 28, 0), [old], V2) is None


def _score(minutes_online: float, params, node: dict) -> float:
    start, end = h(0), h(1.2)
    row = {"node_id": "n", "miner_hotkey": "hk", "status": "qualified", "qualified_at": "2027-01-20T11:00:00Z", "qualification": {"outcome": "pass"}, "perf": 1.0,
           "outages": [{"started_at": (start + dt.timedelta(minutes=minutes_online)).isoformat(), "ended_at": None}], **node}
    return score_tempo(build_inputs([row], [], [], {}, start, end, "", params), end, 72, params).scores["n"]


def test_maintenance_without_an_end_no_longer_keeps_the_full_idle_score():
    """Online for 2 of 72 minutes: 0.7 under version 1 with maintenance until 2099, the same as a server that was always there."""
    forever = {"maintenance_until": "2099-01-01T00:00:00Z", "maintenance": [{"starts_at": "2027-01-01T00:00:00Z", "ends_at": "2099-01-01T00:00:00Z", "announced_at": "2026-12-26T00:00:00Z"}]}
    real = {"maintenance_until": "2027-01-20T12:36:00Z", "maintenance": [{"starts_at": "2027-01-20T12:00:00Z", "ends_at": "2027-01-20T12:36:00Z", "announced_at": "2027-01-19T12:00:00Z"}]}
    assert _score(2, V1, forever) == 0.7
    assert _score(2, V2, forever) == _score(2, V2, {}) == pytest.approx(0.2 + 0.5 * 2 / 72, abs=1e-6)
    assert _score(2, V2, real) == pytest.approx(0.2 + 0.5 * 2 / (72 - 34), abs=1e-6)  # the 34 announced offline minutes, not the 36 after them
