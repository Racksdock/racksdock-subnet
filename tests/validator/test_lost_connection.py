"""A node that goes away in the middle of a qualification (seen twice on the first real node: a spot server taken back by its
provider) is an interrupted run, not a list of failed checks."""
from types import SimpleNamespace

import pytest

from racksdock_subnet.core.keys import SigningKey
from racksdock_subnet.core.schemas import CheckResult
from racksdock_subnet.validator import qualify
from racksdock_subnet.validator.suite import checks as ck
from racksdock_subnet.validator.suite.runner import SSHRunner


class Done:
    """What asyncssh hands back for a command: no exit status and no signal when the channel ended under it."""

    def __init__(self, exit_status, stdout=""):
        self.exit_status, self.exit_signal, self.stdout, self.stderr = exit_status, None, stdout, ""


class Conn:
    def __init__(self, answers):
        self.answers, self.closed = list(answers), False

    async def run(self, cmd, check=False):
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            self.closed = True
            raise a
        return a

    def is_closed(self):
        return self.closed

    def close(self):
        self.closed = True


class Runner(SSHRunner):
    """The real runner on scripted connections: each connect takes the next one, None stands for a server that is gone."""

    def __init__(self, conns):
        super().__init__("192.0.2.1", 22, "u", "/nokey", "ssh-ed25519 AAAA")
        self.conns = list(conns)

    async def _connect(self):
        if self._conn is None:
            nxt = self.conns.pop(0) if self.conns else None
            if nxt is None:
                raise OSError("connect failed")
            self._conn = nxt
        return self._conn


@pytest.mark.asyncio
async def test_the_runner_notices_a_connection_that_ended_under_a_command():
    r = Runner([Conn([Done(0, "ok"), Done(None, "half an out")])])
    assert (await r.run("one")).stdout == "ok" and not r.dropped
    out = await r.run("two")
    assert out.stdout == "half an out" and r.dropped  # the caller still gets what arrived; the flag says it is not a result
    assert not await r.alive(timeout=1) and r.dropped  # nothing answers any more

    r = Runner([Conn([ConnectionResetError("reset")]), Conn([Done(0)])])
    with pytest.raises(ConnectionResetError):
        await r.run("one")
    assert r.dropped
    assert await r.alive(timeout=1) and not r.dropped  # only the connection broke: the instance answers on a new one

    r = Runner([Conn([TimeoutError()])])  # a command that runs out of time is the check's own failure
    with pytest.raises(TimeoutError):
        await r.run("slow", timeout=1)
    assert not r.dropped
    r = Runner([])  # a server that never let us in is a failed check, not a lost connection
    with pytest.raises(OSError):
        await r.run("one")
    assert not r.dropped


class Prof:
    dcgm_level = 3

    def enabled(self, cid):
        return True


class Prog:
    def __init__(self):
        self.events = []

    async def start(self, cid, name):
        self.events.append(("start", cid))

    async def done(self, res):
        self.events.append(("done", res.id, "skipped" if res.skipped else ("pass" if res.passed else "fail"), res.error))


def _suite(monkeypatch, runner):
    async def q7_fine(ctx):
        await ctx.runner.run("bandwidth")
        return CheckResult(id="Q7", name="Host-device bandwidth", passed=True)

    async def q8_cut(ctx):
        out = await ctx.runner.run("nccl")
        return CheckResult(id="Q8", name="NCCL collectives", passed=out.stdout == "full output", error=None if out.stdout == "full output" else "unparseable output")

    async def q9_after(ctx):
        await ctx.runner.run("cpu")
        return CheckResult(id="Q9", name="CPU", passed=True)

    monkeypatch.setattr(ck, "FULL_ORDER", [q7_fine, q8_cut, q9_after])
    return SimpleNamespace(profile=Prof(), runner=runner, interrupted=None)


@pytest.mark.asyncio
async def test_a_server_that_goes_away_ends_the_run_there_and_fails_nothing(monkeypatch):
    ctx = _suite(monkeypatch, Runner([Conn([Done(0), Done(None, "")])]))  # gone during Q8, and it does not come back
    prog = Prog()
    results = await ck.run_suite(ctx, kind="full", progress=prog)
    assert [(r.id, r.passed, r.skipped) for r in results] == [("Q7", True, False), ("Q8", False, True)]
    assert results[1].error == ck.CONNECTION_LOST and results[1].name == "NCCL collectives" and ctx.interrupted == "Q8"
    assert prog.events == [("start", "Q7"), ("done", "Q7", "pass", None), ("start", "Q8"), ("done", "Q8", "skipped", ck.CONNECTION_LOST)]


@pytest.mark.asyncio
async def test_a_connection_that_only_broke_gets_the_check_once_more(monkeypatch):
    ctx = _suite(monkeypatch, Runner([Conn([Done(0), Done(None, "half")]), Conn([Done(0), Done(0, "full output"), Done(0)])]))
    results = await ck.run_suite(ctx, kind="full")
    assert [(r.id, r.passed) for r in results] == [("Q7", True), ("Q8", True), ("Q9", True)] and ctx.interrupted is None


@pytest.mark.asyncio
async def test_an_interrupted_qualification_publishes_no_record(monkeypatch):
    """The node is neither qualified nor quarantined by a run that lost its server: the console shows the run as interrupted,
    nothing is published, and the caller gets one clear error to log and back off on."""
    sent, published, closed = [], [], []

    class Platform:
        key = SigningKey.generate()
        base_url = "http://platform"

        async def progress(self, payload):
            sent.append(payload)

        async def publish(self, kind, payload):
            published.append(kind)

    boot = SimpleNamespace(ok=True, errors=[], gpu_ids=["sha256:g"], result=None)
    sess = SimpleNamespace(boot=boot, time_to_active_s=20.0, instance_id="inst_1", info={"attestation": {}})

    class Sessions:
        async def open(self, node, deadline_s, name):
            return sess

        def runner(self, s):
            return SimpleNamespace(close=_noop)

        async def close(self, s):
            closed.append(s.instance_id)

    async def _noop():
        return None

    async def suite(ctx, kind="full", only=None, progress=None):
        await progress.start("Q8", "NCCL collectives")
        res = CheckResult(id="Q8", name="NCCL collectives", passed=False, skipped=True, error=ck.CONNECTION_LOST)
        await progress.done(res)
        ctx.interrupted = "Q8"
        return [res]

    monkeypatch.setattr(qualify, "run_suite", suite)
    cfg = SimpleNamespace(reference_set=None, trust=SimpleNamespace(dev=False), iperf_endpoints=[], calibration_profiles=[], hotkey="5Gval")
    node = {"node_id": "sha256:" + "ab" * 32, "registration": {"profile": "b300x8", "claimed_spec": {"vcpus": 184}}}
    with pytest.raises(qualify.SessionInterrupted, match="connection to the server was lost during Q8"):
        await qualify.qualify_node(cfg, Platform(), Sessions(), node, kind="full")
    assert published == [] and closed == ["inst_1"]
    assert sent[-1]["outcome"] == "interrupted"
    q8 = [m for m in sent if m.get("step_id") == "Q8"][-1]
    assert q8["state"] == "skipped" and q8["detail"] == ck.CONNECTION_LOST


@pytest.mark.asyncio
async def test_closing_a_session_does_not_wait_for_an_offline_host():
    """The platform answers 'teardown pending: host offline' for as long as the host is away: waiting the full two minutes of
    polls (six on the real platform) proves nothing."""
    polls = []

    class Platform:
        async def delete_instance(self, iid):
            return None

        async def instance(self, iid):
            polls.append(iid)
            return {"status": "deleting", "status_details": "teardown pending: host offline"}

    s = qualify.Sessions(None, Platform(), None, "ssh-ed25519 AAAA", None, poll_s=0.01)
    await s.close(SimpleNamespace(instance_id="inst_1"))
    assert len(polls) == 1
