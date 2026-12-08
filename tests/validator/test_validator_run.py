"""`racksdock-validator run`: what the operator sees. The log is on, and weights the chain did not accept are never reported as set."""
import asyncio
import logging

import pytest
from typer.testing import CliRunner

from racksdock_subnet.core.chainclient import ChainRefused
from racksdock_subnet.validator import cli
from racksdock_subnet.validator import validator as validator_module
from racksdock_subnet.validator.config import ValidatorConfig
from racksdock_subnet.validator.validator import Validator

NODE = {"node_id": "sha256:n1", "hotkey": "5Fm1", "qualified_at": "2026-10-22T01:00:00Z", "qualification_outcome": "pass", "perf": 1.0,
        "last_attestation_ok": True, "critical_fault": False, "duplicate_dispute": False, "minutes_rented": 5.0, "minutes_available": 0.0,
        "minutes_failed": 0.0, "minutes_maintenance": 0.0, "strikes": 0.0, "canary_pass_rate_30d": 1.0, "registered_block": 10, "deployment": "vm"}
SNAPSHOT = {"schema": "racksdock.scoring-snapshot.v1", "window_start": "2026-10-22T01:55:00+00:00", "window_end": "2026-10-22T02:00:00+00:00",
            "tempo_s": 300, "utilization_7d": 0.0, "inputs": [NODE]}


def test_run_shows_its_log_lines_on_the_terminal(monkeypatch):
    """Python prints warnings only unless logging is set up: a healthy validator used to show an empty screen."""

    class QuietValidator:
        def __init__(self, cfg):
            pass

        async def run(self):
            validator_module.log.info("validator started: hotkey=%s", "5Gval")

    monkeypatch.setattr(validator_module, "Validator", QuietValidator)
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    root.handlers.clear()
    root.setLevel(logging.WARNING)
    try:
        res = CliRunner().invoke(cli.app, ["run"])
        assert res.exit_code == 0, res.output
        assert "racksdock.validator INFO validator started: hotkey=5Gval" in res.output
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)


def _validator(tmp_path) -> Validator:
    v = Validator(ValidatorConfig(state_dir=tmp_path / "state", chain_kind="mock", chain_file=tmp_path / "chain.json", hotkey="5Gval", tempo_s=300))
    v.chain.register("5Gval", is_validator=True)
    v.chain.register("5Fm1")

    async def snapshot():
        return SNAPSHOT

    v.fetch_snapshot = snapshot
    return v


def test_a_round_is_logged_and_recorded_when_the_chain_accepts_the_weights(tmp_path, caplog):
    v = _validator(tmp_path)
    accept = v.chain.set_weights

    def set_once(hotkey, weights):
        v.stop()
        return accept(hotkey, weights)

    v.chain.set_weights = set_once
    with caplog.at_level(logging.INFO):
        asyncio.run(v.run())
    text = caplog.text
    miner = next(n.uid for n in v.chain.neurons() if n.hotkey == "5Fm1")
    assert "validator started: hotkey=5Gval" in text and f"weights set: {{{miner}: 1.0}}" in text and "scoring: 1 node(s)" in text
    assert "scoring failed" not in text
    assert (tmp_path / "state" / "last_scoring.json").exists() and v.chain.weights_of("5Gval") == {miner: 1.0}


@pytest.mark.parametrize("refusal", ["raises", "returns false"])
def test_weights_the_chain_refuses_are_a_failed_round(tmp_path, caplog, refusal):
    """No validator permit yet, too little stake: the chain says no. That round must read as failed, with the reason, and
    leave no last_scoring.json behind."""
    v = _validator(tmp_path)

    def refuse(hotkey, weights):
        v.stop()
        if refusal == "raises":
            raise ChainRefused("the chain refused the weights: NeuronNoValidatorPermit (wait for the next epoch)")
        return False

    v.chain.set_weights = refuse
    with caplog.at_level(logging.INFO):
        asyncio.run(v.run())
    text = caplog.text
    assert "scoring failed: the chain " in text and "weights set" not in text and "scoring: " not in text
    if refusal == "raises":
        assert "NeuronNoValidatorPermit (wait for the next epoch)" in text
    assert not (tmp_path / "state" / "last_scoring.json").exists() and v.chain.weights_of("5Gval") == {}
