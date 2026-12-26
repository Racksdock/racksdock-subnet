"""The scoring rules by version (README, "Rule versions").

All validators have to switch to new rules in the same window, or their weights differ. So the scoring is never edited in place: a
change is a new version with a start date in SCHEDULE, published before that date. The platform builds a snapshot with the version
in force when the window starts and names it in the signed snapshot. A validator scores with the version the snapshot names, and
refuses one it does not have.

To change the scoring:

1. give `Params` a new field whose default keeps the rules as they were (the defaults are version 1);
2. add a version to SCHEDULE that sets the field, with a start date and one line that says what changes;
3. add `tests/validator/vectors/rules_v<N>.json`, and list the change in CHANGELOG.md and in the README table.

A published version is never edited, and its start date does not move once it has passed.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from .scorer import Params


@dataclass(frozen=True)
class Rules:
    version: int
    params: Params
    change: str                           # one line for miners and validators: what differs from the version before
    starts_at: dt.datetime | None = None  # UTC; only version 1 has none, it holds from the first window on


SCHEDULE: tuple[Rules, ...] = (
    Rules(version=1, params=Params(), change="the first version"),
    Rules(version=2, params=Params(maintenance_hours=4, maintenance_hours_30d=8, maintenance_notice_hours=24), starts_at=dt.datetime(2027, 1, 4, tzinfo=dt.UTC),
          change="maintenance has limits (4 h at a time, 8 h in 30 days, announced 24 h before, not during a rental), and only its offline minutes are excused"),
)


class UnknownRules(RuntimeError):
    """A snapshot names a version of the rules that this software does not have."""


def latest() -> Rules:
    """The newest version this software has, whether it has started or not."""
    return SCHEDULE[-1]


def rules_at(moment: dt.datetime) -> Rules:
    """The version in force at a moment. A window is scored with the version in force when the window STARTS, so new rules never
    count time from before their start date."""
    return [r for r in SCHEDULE if r.starts_at is None or r.starts_at <= moment][-1]


def next_rules(moment: dt.datetime) -> Rules | None:
    """The version that starts next after a moment, when one is published."""
    return next((r for r in SCHEDULE if r.starts_at is not None and r.starts_at > moment), None)


def rules_fields(moment: dt.datetime) -> dict:
    """What the platform states about the rules, signed inside every snapshot and shown on /v1/scoring/params: the version in
    force at `moment`, and the next one from the day it is published."""
    upcoming = next_rules(moment)
    return {
        "rules_version": rules_at(moment).version,
        "next_rules": {"version": upcoming.version, "starts_at": upcoming.starts_at.isoformat(), "change": upcoming.change} if upcoming else None,
    }


def rules_of(payload: dict) -> Rules:
    """The rules a snapshot was built with, which are the ones to score it with. A snapshot that names none comes from a platform
    older than the versions, and all of those used version 1."""
    version = int(payload.get("rules_version") or 1)
    for r in SCHEDULE:
        if r.version == version:
            return r
    raise UnknownRules(f"the platform scored this window with rules version {version}, and this software has only up to version {latest().version}: "
                       "update racksdock-subnet and start the validator again")


def update_notice(payload: dict) -> str | None:
    """The warning for a validator that does not have the announced next version, while there is still time to update."""
    upcoming = payload.get("next_rules")
    version = upcoming.get("version") if isinstance(upcoming, dict) else None
    if not isinstance(version, int) or version <= latest().version:
        return None
    return (f"scoring rules version {version} start at {upcoming.get('starts_at')}, and this software has only up to version {latest().version}: "
            "update racksdock-subnet before then, or this validator stops setting weights")


def schedule_difference(payload: dict) -> str | None:
    """How a snapshot departs from the published schedule, or None when it follows it."""
    used, due = rules_of(payload), rules_at(dt.datetime.fromisoformat(payload["window_start"]))
    if used.version == due.version:
        return None
    return f"rules: the snapshot was built with version {used.version}, and the published schedule has version {due.version} for this window"
