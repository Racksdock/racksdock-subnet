"""What `racksdock-validator audit` reports (docs/04 §6): the platform-signed snapshot next to its rebuild from the public
endpoints, and this validator's weights next to the round the platform recorded for the same window."""
from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field

from .rules import Rules, latest
from .scorer import NodeInputs, TempoResult

MATCH = "snapshot matches the public records; weights match the platform's round"
MATCH_NO_ROUND = "snapshot matches the public records; the platform has no round for this window, so the weights were not compared"


@dataclass
class AuditReport:
    platform_url: str
    platform_key: str
    payload: dict                         # the signed snapshot, signature already checked against platform_key
    rules: Rules                          # the version of the scoring rules the snapshot names
    records: dict[str, int]               # public records read: nodes, leases, and evidence per kind
    snapshot_inputs: list[NodeInputs]
    rebuilt_inputs: list[NodeInputs]      # the same inputs, built here from the public endpoints alone
    result: TempoResult                   # this validator's scoring of the snapshot
    platform_round: dict | None           # the platform's own recorded scoring of this window, when it has one
    round_note: str = ""                  # why there is no comparable round
    rules_diffs: list[str] = field(default_factory=list)  # the snapshot does not follow the published schedule of rules
    input_diffs: list[str] = field(default_factory=list)
    round_diffs: list[str] = field(default_factory=list)

    @property
    def diffs(self) -> list[str]:
        return self.rules_diffs + self.input_diffs + self.round_diffs

    @property
    def verdict(self) -> str:
        if self.diffs:
            n = len(self.diffs)
            return f"{n} difference{'s' if n != 1 else ''} found (the DIFF lines above)"
        return MATCH if self.platform_round is not None else MATCH_NO_ROUND


def differing_fields(a: NodeInputs, b: NodeInputs) -> list[str]:
    """Names of the values two inputs for one node disagree on (floats compared to 1e-6)."""
    da, db = asdict(a), asdict(b)
    out = []
    for k, va in da.items():
        vb = db.get(k)
        same = abs(va - vb) < 1e-6 if isinstance(va, float) and isinstance(vb, float) else va == vb
        if not same:
            out.append(k)
    return out


def _node(node_id: str) -> str:
    return node_id.split(":", 1)[-1][:12]


def _time(iso: str) -> str:
    return dt.datetime.fromisoformat(iso).astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M:%S")


def _table(rows: list[list[str]], right: frozenset[int] = frozenset()) -> list[str]:
    """Plain aligned columns; the columns in `right` hold numbers. No colour, no box characters: it must paste cleanly."""
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return ["  " + "  ".join(c.rjust(w) if i in right else c.ljust(w) for i, (c, w) in enumerate(zip(r, widths, strict=True))).rstrip() for r in rows]


def _rules_lines(r: AuditReport) -> list[str]:
    since = f", in force since {_time(r.rules.starts_at.isoformat())} UTC" if r.rules.starts_at else ""
    out = [f"  rules        version {r.rules.version}{since}"]
    upcoming = r.payload.get("next_rules")
    if upcoming:
        out.append(f"  next rules   version {upcoming['version']} from {_time(upcoming['starts_at'])} UTC: {upcoming['change']}")
        if upcoming["version"] > latest().version:
            out.append("               this software does not have it yet: update racksdock-subnet before then")
    return out + [f"  DIFF {d}" for d in r.rules_diffs]


def format_audit(r: AuditReport) -> str:
    p = r.payload
    tempo_s = float(p["tempo_s"])
    out = ["RacksDock validator audit", "",
           "Platform",
           f"  address      {r.platform_url}",
           f"  signing key  {r.platform_key[:16]}...  (snapshot signature valid)",
           f"  window       {_time(p['window_start'])} -> {_time(p['window_end'])} UTC  ({tempo_s:g} s = {tempo_s / 60:g} min)",
           f"  utilization  {float(p.get('utilization_7d', 0.0)):.3f}", *_rules_lines(r), ""]

    out.append("1. Snapshot against the public records")
    kinds = ", ".join(f"{k} {v}" for k, v in r.records.items() if k not in ("nodes", "leases"))
    evidence = sum(v for k, v in r.records.items() if k not in ("nodes", "leases"))
    out += [f"  read from the public endpoints: {r.records.get('nodes', 0)} nodes, {r.records.get('leases', 0)} leases, {evidence} evidence records" + (f" ({kinds})" if kinds else ""), ""]
    snap = {i.node_id: i for i in r.snapshot_inputs}
    mine = {i.node_id: i for i in r.rebuilt_inputs}
    rows = [["node", "miner", "tier", "rented", "available", "failed", "maint", "perf", "strikes", "check"]]
    both_sides = {**mine, **snap}
    by_miner = sorted(both_sides, key=lambda n: (both_sides[n].hotkey, n))  # a miner's nodes together
    for nid in by_miner:
        i = both_sides[nid]
        if nid not in mine:
            check = "DIFF: only in the snapshot"
        elif nid not in snap:
            check = "DIFF: only in the public records"
        else:
            fields = differing_fields(snap[nid], mine[nid])
            check = "DIFF: " + ", ".join(fields) if fields else "same"
        rows.append([_node(nid), i.hotkey[:8], i.deployment, f"{i.minutes_rented:.1f}", f"{i.minutes_available:.1f}", f"{i.minutes_failed:.1f}",
                     f"{i.minutes_maintenance:.1f}", f"{i.perf:.4f}", f"{i.strikes:.2f}", check])
    if len(rows) > 1:
        out += [*_table(rows, right=frozenset({3, 4, 5, 6, 7, 8})), "  (rented, available, failed, maint: minutes in the window)", ""]
    values = len(NodeInputs.__dataclass_fields__)
    both = len(set(snap) & set(mine))
    out.append(f"  {both} node{'s' if both != 1 else ''} compared, {values} values each: " + ("no difference" if not r.input_diffs else f"{len(r.input_diffs)} difference{'s' if len(r.input_diffs) != 1 else ''}"))
    out += [*(f"  DIFF {d}" for d in r.input_diffs), ""]

    out.append("2. Weights")
    rows = [["node", "gate", "A", "P", "R", "tier", "score"]]
    for nid in (n for n in by_miner if n in snap):
        d = r.result.details.get(nid, {})
        if nid in r.result.scores:
            rows.append([_node(nid), "passed", f"{d.get('A', 0):.3f}", f"{d.get('P', 0):.3f}", f"{d.get('R', 0):.3f}", f"{d.get('tier_factor', 1.0):.1f}", f"{r.result.scores[nid]:.6f}"])
        else:
            rows.append([_node(nid), "not scored: " + "; ".join(d.get("gate_reasons") or ["no reason recorded"]), "", "", "", "", ""])
    if len(rows) > 1:
        out += [*_table(rows, right=frozenset({2, 3, 4, 5, 6})), "  (A availability, P performance, R rented share; score = weighted sum x tier)", ""]
    ours = r.result.hotkey_weights
    if r.platform_round is None:
        rows = [["miner", "ours"], *([hk[:8], f"{w:.8f}"] for hk, w in sorted(ours.items())), ["burn", f"{r.result.burn:.8f}"]]
        out += [*_table(rows, right=frozenset({1})), "", f"  not compared: {r.round_note or 'the platform has no round for this window'}"]
    else:
        theirs = r.platform_round.get("hotkey_weights") or {}
        rows = [["miner", "ours", "platform", "check"]]
        for hk in sorted(set(ours) | set(theirs)):
            a, b = ours.get(hk), theirs.get(hk)
            same = a is not None and b is not None and round(a, 8) == round(b, 8)
            rows.append([hk[:8], "-" if a is None else f"{a:.8f}", "-" if b is None else f"{b:.8f}", "same" if same else "DIFF"])
        b = float(r.platform_round.get("burn") or 0.0)
        rows.append(["burn", f"{r.result.burn:.8f}", f"{b:.8f}", "same" if round(r.result.burn, 8) == round(b, 8) else "DIFF"])
        out += _table(rows, right=frozenset({1, 2}))
        scored_same = list(r.platform_round.get("scored") or []) == list(r.result.scored)
        out.append(f"  nodes scored: ours {len(r.result.scored)}, platform {len(r.platform_round.get('scored') or [])}" + (" (the same nodes)" if scored_same else " (DIFF: not the same nodes)"))
    out += [*(f"  DIFF {d}" for d in r.round_diffs), "", f"Result: {r.verdict}"]
    return "\n".join(out)
