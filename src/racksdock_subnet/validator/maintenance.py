"""Announced maintenance: what the rules allow, and how many minutes of a window it excuses (README, "Maintenance").

Pure functions over public records. The platform asks `refusal` before it accepts an announcement. Every validator asks the same
question again when it counts a window, so an announcement outside the limits excuses nothing, whoever accepted it.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from .scorer import Params

Span = tuple[dt.datetime, dt.datetime]
PERIOD = dt.timedelta(days=30)
LOOKBACK = PERIOD + dt.timedelta(days=5)  # announcements that ended longer ago than this can no longer change a current window


def _ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


@dataclass(frozen=True)
class Announcement:
    starts_at: dt.datetime
    ends_at: dt.datetime
    announced_at: dt.datetime  # when the platform received it

    @classmethod
    def read(cls, row: dict) -> Announcement:
        return cls(_ts(row["starts_at"]), _ts(row["ends_at"]), _ts(row["announced_at"]))


def _hours(d: dt.timedelta) -> str:
    return f"{d.total_seconds() / 3600:.4g} h"


def _alone(a: Announcement, p: Params) -> str | None:
    """The limits one announcement is held to by itself: its length and its notice."""
    longest, notice = dt.timedelta(hours=p.maintenance_hours), dt.timedelta(hours=p.maintenance_notice_hours)
    if a.ends_at - a.starts_at > longest:
        return f"the maintenance is {_hours(a.ends_at - a.starts_at)} long, and the limit is {_hours(longest)}"
    if a.starts_at - a.announced_at < notice:
        return f"maintenance is announced at least {_hours(notice)} before it starts: from now, the earliest start is {(a.announced_at + notice).isoformat().replace('+00:00', 'Z')}"
    return None


def refusal(a: Announcement, others: list[Announcement], p: Params) -> str | None:
    """Why the rules do not allow an announcement, None when they do. `others` are the node's other announcements; those made
    before this one, and inside the limits themselves, use up the hours of the 30 days that end with this one."""
    if p.maintenance_hours is None:
        return None  # version 1 has no limits
    if why := _alone(a, p):
        return why
    since, total = a.ends_at - PERIOD, dt.timedelta(hours=p.maintenance_hours_30d)
    used = sum((max(dt.timedelta(0), min(o.ends_at, a.ends_at) - max(o.starts_at, since)) for o in others if o.announced_at < a.announced_at and _alone(o, p) is None),
               dt.timedelta(0))
    if used + (a.ends_at - a.starts_at) > total:
        return f"the limit is {_hours(total)} of maintenance in 30 days: {_hours(used)} are used, and this one is {_hours(a.ends_at - a.starts_at)} long"
    return None


def _union(spans: list[Span]) -> list[Span]:
    out: list[Span] = []
    for lo, hi in sorted(s for s in spans if s[0] < s[1]):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _both(a: list[Span], b: list[Span]) -> list[Span]:
    return _union([(max(x[0], y[0]), min(x[1], y[1])) for x in _union(a) for y in _union(b)])


def _minutes(spans: list[Span]) -> float:
    return sum((hi - lo).total_seconds() for lo, hi in spans) / 60


def excused_minutes(rows: list[dict], offline: list[Span], rented: list[Span], window: Span, p: Params) -> float:
    """Minutes of the window that do not count against availability: the server was offline, inside maintenance the rules allow,
    and no customer was renting it. A server that stays online during its maintenance needs no excuse: those minutes count as
    available."""
    announced = [Announcement.read(r) for r in rows]
    allowed = [(a.starts_at, a.ends_at) for a in announced if refusal(a, announced, p) is None]
    away = _both(_both([window], allowed), offline)
    return _minutes(away) - _minutes(_both(away, rented))
