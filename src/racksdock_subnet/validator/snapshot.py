"""Build scorer inputs from the public evidence feed for one tempo window."""
from __future__ import annotations

import datetime as dt

from .maintenance import excused_minutes
from .scorer import NodeInputs, Params, decayed_strikes


def _ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def _overlap_minutes(a0: dt.datetime, a1: dt.datetime, b0: dt.datetime, b1: dt.datetime) -> float:
    lo, hi = max(a0, b0), min(a1, b1)
    return max(0.0, (hi - lo).total_seconds() / 60)


CANARY_LOOKBACK = dt.timedelta(hours=12)  # a passed canary (or qualification) vouches for idle availability this long: twice the mean canary interval, so an idle node does not drop out of funding between canaries (docs/04 §3)


def evidence_window(window_start: dt.datetime) -> dict[str, str]:
    """Which records a scoring window needs, per kind, as ISO `since` cut-offs. Every validator (full or light, and the platform
    building the light snapshot) fetches with exactly these bounds, so the same window yields the same inputs: a global
    "newest N records" cut would let probes (one a minute) push the canaries out of reach and make results depend on fetch size."""
    iso = lambda t: t.isoformat().replace("+00:00", "Z")  # noqa: E731
    return {"canary": iso(window_start - CANARY_LOOKBACK), "inrental": iso(window_start - CANARY_LOOKBACK), "probe": iso(window_start)}


def build_inputs(nodes: list[dict], leases: list[dict], evidence: list[dict], verification: dict[str, dict], window_start: dt.datetime, window_end: dt.datetime,
                 validator_key: str, params: Params = Params()) -> list[NodeInputs]:
    """nodes/leases from the validator endpoints; evidence = canary + inrental + probe records in the window (all validators pooled);
    params = the rules in force for the window (rules.py)."""
    tempo_minutes = (window_end - window_start).total_seconds() / 60
    out = []
    inrental_by_instance: dict[str, list[dict]] = {}
    canaries_by_node: dict[str, list[dict]] = {}
    for e in evidence:
        pl = e["envelope"]["payload"]
        if e["kind"] == "inrental":
            inrental_by_instance.setdefault(pl["instance_id"], []).append(pl)
        elif e["kind"] == "canary":
            canaries_by_node.setdefault(pl["node_id"], []).append(pl)
    for n in nodes:
        nid = n["node_id"]
        q = n.get("qualification") or {}
        # host outages (platform-recorded, public): time the host agent was unreachable is neither rented nor available
        outages = [(_ts(o["started_at"]), _ts(o["ended_at"]) if o.get("ended_at") else window_end) for o in (n.get("outages") or []) if o.get("started_at")]
        if n.get("offline_since") and not any(o1 >= window_end for _, o1 in outages):
            outages.append((_ts(n["offline_since"]), window_end))  # dropped but not yet declared an outage: still offline now

        def offline_within(b0: dt.datetime, b1: dt.datetime, _outages=tuple(outages)) -> float:
            return sum(_overlap_minutes(o0, o1, b0, b1) for o0, o1 in _outages)

        offline_total = min(tempo_minutes, offline_within(window_start, window_end))
        # rented minutes: tenant leases overlapping the window whose in-rental checks (ours) passed
        rented = 0.0
        last_att_ok = True
        for lease in leases:
            if lease["node_id"] != nid or lease["is_validator"] or not lease.get("active_at"):
                continue
            a0, a1 = _ts(lease["active_at"]), _ts(lease["released_at"]) if lease.get("released_at") else window_end
            checks = inrental_by_instance.get(lease["instance_id"], [])
            mine = [c for c in checks if c["validator_key"] == validator_key]
            observed = mine or checks
            # a check the node-agent did not answer (tenant stopped it, VM frozen) is inconclusive (docs/03 §7): the attestation
            # state comes from conclusive checks only; such minutes still count as rented while the instance's SSH port answers
            conclusive = [c for c in observed if c.get("agent_reachable") is not False]
            # only this window's checks count (an old failure must not gate a node forever); with none in the window, the latest
            # conclusive check decides the attestation state, but only while the rental is still live: once it is released the
            # readiness canary and any later qualification re-attest the GPUs, so an ended rental's last check says nothing now
            in_window = [c for c in conclusive if not c.get("checked_at") or window_start <= _ts(c["checked_at"]) <= window_end]
            if not in_window and conclusive and not lease.get("released_at"):
                in_window = [max(conclusive, key=lambda c: c.get("checked_at") or "")]
            inconclusive_in_window = [c for c in observed if c.get("agent_reachable") is False and c.get("checked_at") and window_start <= _ts(c["checked_at"]) <= window_end]
            att_ok = bool(in_window) and all(c["attestation_ok"] and c["gpu_ids_match"] for c in in_window)
            port_ok = all(c.get("reachable") is not False for c in inconclusive_in_window)
            if (att_ok or (not in_window and not conclusive)) and port_ok:
                # attested (or never contradicted) and the tenant's machine answers: served
                lo, hi = max(a0, window_start), min(a1, window_end)
                gone = offline_within(lo, hi) if hi > lo else 0.0  # the tenant was not served while the host was offline
                rented += max(0.0, _overlap_minutes(a0, a1, window_start, window_end) - gone)
            elif in_window and not att_ok:
                last_att_ok = False
        # available minutes: idle time covered by a passed canary in the window or within the look-back before it; offline time never counts
        cans = canaries_by_node.get(nid, [])
        failed = [c for c in cans if c["outcome"] in ("fail", "refused") and window_start <= _ts(c["finished_at"]) <= window_end]
        passed = [c for c in cans if c["outcome"] == "pass" and _ts(c["finished_at"]) >= window_start - CANARY_LOOKBACK]
        # a passed qualification is at least as strong as a canary: a freshly qualified node is available until its first canary
        if n.get("status") == "qualified" and n.get("qualified_at") and _ts(n["qualified_at"]) >= window_start - CANARY_LOOKBACK:
            passed.append({"outcome": "pass", "finished_at": n["qualified_at"], "kind": "qualification"})
        idle = max(0.0, tempo_minutes - rented - offline_total)  # offline minutes are neither rented nor idle-available
        if failed:
            available, failed_min = 0.0, idle
        elif passed:
            available, failed_min = idle, 0.0
        else:
            available, failed_min = 0.0, 0.0  # no evidence of availability -> no idle pay
        failed_min += offline_total
        if params.maintenance_hours is None:  # version 1: an announcement that has not ended excuses the whole window
            maintenance = tempo_minutes if n.get("maintenance_until") and _ts(n["maintenance_until"]) > window_start else 0.0
        else:
            tenants = [(_ts(x["active_at"]), _ts(x["released_at"]) if x.get("released_at") else window_end)
                       for x in leases if x["node_id"] == nid and not x["is_validator"] and x.get("active_at")]
            maintenance = excused_minutes(n.get("maintenance") or [], outages, tenants, (window_start, window_end), params)
        ver = verification.get(nid, {})
        strikes = decayed_strikes([{"at": s["at"], "weight": s["weight"]} for s in ver.get("strikes", [])], window_end, params.strike_decay_days)
        can_total = ver.get("canaries", {}).get("total") or 0
        can_pass = ver.get("canaries", {}).get("passed") or 0
        out.append(NodeInputs(
            node_id=nid, hotkey=n["miner_hotkey"], qualified_at=n.get("qualified_at"), qualification_outcome=q.get("outcome") if n.get("status") == "qualified" else None,
            perf=float(n.get("perf") or 0.0), last_attestation_ok=last_att_ok and not n.get("critical_fault"), critical_fault=bool(n.get("critical_fault")),
            duplicate_dispute=False, minutes_rented=rented, minutes_available=available, minutes_failed=failed_min,
            minutes_maintenance=maintenance,
            strikes=strikes, canary_pass_rate_30d=(can_pass / can_total) if can_total else 1.0, registered_block=int(n.get("registered_block") or 0),
            deployment=str((n.get("registration") or {}).get("deployment") or "vm"),
        ))
    return out
