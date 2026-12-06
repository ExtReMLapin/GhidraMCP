"""Load progress: what a Ghidra monitor reports, the `progress` object, and MCP notifications.

No JVM here: monitors are small stand-ins with the getters Ghidra's TaskMonitor has.
"""

import asyncio
from types import SimpleNamespace

import anyio
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from ghidra_mcp import server as server_module
from ghidra_mcp.headless import (
    LOAD_STEPS,
    HeadlessOptions,
    HeadlessSession,
    progress_info,
    read_monitor,
)
from ghidra_mcp.server import ProgressReporter, create_server, progress_notification
from schema_check import check_output


class FakeMonitor:
    def __init__(self, message=None, progress=-1, maximum=0, indeterminate=False):
        self.message, self.progress, self.maximum = message, progress, maximum
        self.indeterminate = indeterminate

    def getMessage(self):
        return self.message

    def getProgress(self):
        return self.progress

    def getMaximum(self):
        return self.maximum

    def isIndeterminate(self):
        return self.indeterminate


class FakeAnalysisMonitor(FakeMonitor):
    """What ProgressMonitor.java adds for an analysis."""

    def __init__(self, *args, analyzer=None, started=0, tracked=0, address=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.analyzer, self.started, self.tracked, self.address = analyzer, started, tracked, address

    def getAnalyzer(self):
        return self.analyzer

    def getAnalyzersStarted(self):
        return self.started

    def getAnalyzersTracked(self):
        return self.tracked

    def getAddress(self):
        return self.address


NOTHING = {
    "message": None, "current": None, "maximum": None, "percent": None,
    "analyzer": None, "analyzers_started": None, "analyzers_enabled": None, "address": None,
}


# ---- reading a monitor ---------------------------------------------------------------------------


def test_partial_progress_is_reported_with_its_percent():
    got = read_monitor(FakeMonitor("Disassemble", progress=500, maximum=5000))
    assert got == {**NOTHING, "message": "Disassemble", "current": 500, "maximum": 5000, "percent": 10.0}


def test_no_maximum_means_no_percent_not_zero_and_not_a_guess():
    got = read_monitor(FakeMonitor("Searching...", progress=300, maximum=0))
    assert got["current"] == 300
    assert got["maximum"] is None
    assert got["percent"] is None


def test_nothing_reported_yet_is_null_everywhere():
    assert read_monitor(FakeMonitor()) == NOTHING  # message None, progress -1, maximum 0
    assert read_monitor(FakeMonitor("   ")) == NOTHING  # blank message


def test_an_indeterminate_task_has_no_percent_even_with_numbers():
    got = read_monitor(FakeMonitor("Working", progress=5, maximum=10, indeterminate=True))
    assert (got["current"], got["maximum"], got["percent"]) == (5, 10, None)


def test_a_current_above_the_maximum_is_capped_at_100_percent():
    # The monitor's fields are read one by one while Ghidra moves to the next analyzer.
    got = read_monitor(FakeMonitor("x", progress=745472, maximum=57344))
    assert got["percent"] == 100.0


def test_no_monitor_means_nothing_to_report():
    assert read_monitor(None) == NOTHING


def test_a_monitor_that_fails_is_not_an_error():
    class Broken(FakeMonitor):
        def getProgress(self):
            raise RuntimeError("JVM is shutting down")

    assert read_monitor(Broken("x")) == NOTHING


def test_analysis_monitor_tells_analyzer_count_and_cursor():
    monitor = FakeAnalysisMonitor(
        "Decompiling FUN_14000a1b0", 124, 511,
        analyzer="Decompiler Parameter ID", started=24, tracked=26, address="14000a1b0",
    )
    got = read_monitor(monitor, resolve_address=lambda text: text.upper())
    assert got["analyzer"] == "Decompiler Parameter ID"
    assert (got["analyzers_started"], got["analyzers_enabled"]) == (24, 26)
    assert got["address"] == "14000A1B0"
    assert got["percent"] == 24.3


def test_an_address_that_is_not_one_of_the_program_is_dropped():
    monitor = FakeAnalysisMonitor("Searching 152360", tracked=3, address="152360")
    assert read_monitor(monitor, resolve_address=lambda text: None)["address"] is None
    assert read_monitor(monitor)["address"] is None  # no program to check it against


def test_without_tracked_analyzers_the_counts_stay_null():
    # Importing or saving: a ProgressMonitor, but no analyzer list was given to it.
    monitor = FakeAnalysisMonitor("[a.dll]: done!", 1, 2, tracked=0)
    got = read_monitor(monitor)
    assert (got["analyzer"], got["analyzers_started"], got["analyzers_enabled"]) == (None, None, None)


# ---- the progress object -------------------------------------------------------------------------


@pytest.mark.parametrize("status, step", [
    ("opening project", 1), ("importing", 2), ("analyzing", 3), ("saving", 4),
    ("ready", 4), ("no program", 0), ("queued", 0), ("failed", 0), ("starting", 0),
])
def test_step_is_the_rank_of_the_status_among_the_fixed_steps(status, step):
    got = progress_info(status)
    assert (got["phase"], got["step"], got["steps"]) == (status, step, 4)


def test_a_step_without_a_monitor_has_only_its_rank():
    assert progress_info("opening project") == {"phase": "opening project", "step": 1, "steps": 4, **NOTHING}


def test_a_step_with_a_monitor_adds_the_inner_progress():
    got = progress_info("analyzing", FakeMonitor("Disassemble", 500, 5000))
    assert (got["step"], got["message"], got["current"], got["maximum"], got["percent"]) == (
        3, "Disassemble", 500, 5000, 10.0)


def test_a_monitor_is_ignored_when_nothing_is_loading():
    for status in ("queued", "no program", "failed", "ready"):
        got = progress_info(status, FakeMonitor("old", 1, 2))
        assert {k: got[k] for k in NOTHING} == NOTHING


class FakeBackend:
    def __init__(self, status):
        self.status = status


def make_session(status="analyzing"):
    return HeadlessSession(HeadlessOptions(binary=None), FakeBackend(status))


def test_session_reports_the_monitor_of_the_current_step():
    session = make_session("analyzing")
    session._progress_monitor = FakeMonitor("Stack FUN_1", 5, 10)
    session._progress_phase = "analyzing"
    progress = session.describe()["progress"]
    assert (progress["phase"], progress["step"], progress["message"], progress["percent"]) == (
        "analyzing", 3, "Stack FUN_1", 50.0)


def test_session_never_pairs_a_status_with_the_monitor_of_another_step():
    session = make_session("importing")
    session._progress_monitor = FakeMonitor("old analysis", 5, 10)
    session._progress_phase = "analyzing"  # stale: the load has been restarted
    assert session.describe()["progress"]["message"] is None


def test_session_without_a_program_resolves_no_address():
    assert make_session()._resolve_address("14002f248") is None


def test_session_resolves_an_address_only_when_it_is_in_memory():
    session = make_session()

    class Memory:
        def contains(self, address):
            return address == "good"

    class Factory:
        def getAddress(self, text):
            if text == "bad-format":
                raise ValueError("not an address")
            return "good" if text == "14002f248" else "elsewhere"

    session._program = SimpleNamespace(getAddressFactory=lambda: Factory(), getMemory=lambda: Memory())
    assert session._resolve_address("14002f248") == "good"
    assert session._resolve_address("152360") is None  # parsed, but not in the program
    assert session._resolve_address("bad-format") is None


def test_describe_still_has_its_other_fields():
    info = make_session("ready").describe()
    assert {"binary", "status", "error", "project_dir", "project_name", "temporary_project",
            "progress"} <= set(info)


# ---- notification contents -----------------------------------------------------------------------


def info_for(status, **monitor_fields):
    monitor = FakeAnalysisMonitor(**monitor_fields) if monitor_fields else None
    return {"status": status, "progress": progress_info(status, monitor, lambda text: text)}


def test_notification_for_a_step_without_monitor():
    value, total, text = progress_notification(info_for("importing"))
    assert (value, total) == (1.0, 4.0)
    assert text == "importing (step 2/4)"


def test_notification_inside_analysis_follows_analyzers_started():
    info = info_for("analyzing", message="Stack FUN_1", progress=50, maximum=100,
                    analyzer="Stack", started=13, tracked=26, address="14001c410")
    # step 3 of 4: two steps done, then (12 analyzers + half of the 13th) out of 26
    value, total, text = progress_notification(info)
    assert (value, total) == (2 + 12.5 / 26, 4.0)
    assert text == ("analyzing (step 3/4), analyzer 13 of 26 started: Stack FUN_1 50/100 (50%) "
                    "at 14001c410")


def test_notification_without_analyzer_counts_uses_the_monitor_percent():
    info = info_for("importing", message="parsing", progress=25, maximum=100)
    assert progress_notification(info)[0] == 1.25


def test_notification_when_ready_is_complete():
    assert progress_notification({"status": "ready", "progress": progress_info("ready")})[:2] == (4.0, 4.0)


def test_no_notification_without_progress_in_the_status():
    assert progress_notification({"status": "ready"}) is None


# ---- the reporter --------------------------------------------------------------------------------


class Ctx:
    """A FastMCP Context stand-in."""

    def __init__(self, token="t", fail=False):
        self.request_context = SimpleNamespace(meta=SimpleNamespace(progressToken=token))
        self.sent = []
        self.fail = fail

    async def report_progress(self, progress, total=None, message=None):
        if self.fail:
            raise RuntimeError("client gone")
        self.sent.append((progress, total, message))


class NoRequestCtx:
    """A Context outside a request (tests call tools directly): request_context raises."""

    @property
    def request_context(self):
        raise ValueError("Context is not available outside of a request")


def report(reporter, *infos, force=False):
    async def run():
        for info in infos:
            await reporter.report(info, force=force)

    asyncio.run(run())


def test_reporter_is_off_without_a_context_or_a_token_or_a_request():
    for ctx in (None, Ctx(token=None), NoRequestCtx(), SimpleNamespace(request_context=None)):
        reporter = ProgressReporter(ctx)
        assert not reporter.active
        report(reporter, info_for("importing"))  # must not raise


def test_reporter_sends_at_most_one_notification_per_interval():
    ctx = Ctx()
    report(ProgressReporter(ctx, interval=3600), info_for("importing"), info_for("importing"))
    assert len(ctx.sent) == 1
    ctx = Ctx()
    report(ProgressReporter(ctx, interval=3600), info_for("importing"), info_for("importing"),
           force=True)
    assert len(ctx.sent) == 2


def test_reporter_keeps_progress_increasing_even_when_the_figure_falls():
    ctx = Ctx()
    reporter = ProgressReporter(ctx, interval=0)
    high = info_for("analyzing", message="a", progress=90, maximum=100)
    low = info_for("analyzing", message="b", progress=5, maximum=100)  # the next analyzer
    report(reporter, high, low, low)
    values = [value for value, _, _ in ctx.sent]
    assert values == sorted(set(values)) and len(values) == 3


def test_reporter_stops_after_a_failed_notification_and_does_not_raise():
    ctx = Ctx(fail=True)
    reporter = ProgressReporter(ctx, interval=0)
    report(reporter, info_for("importing"))
    assert not reporter.active


# ---- end to end through an MCP client ------------------------------------------------------------


class ScriptedSession:
    """A headless session whose load advances each time the tool waits for it."""

    dynamic = True
    open_roots: list = []

    def __init__(self, ready_after):
        self.polls = 0
        self.ready_after = ready_after
        self.describes = 0
        self.opened = []

    def options_for(self, binary, analyze=True, language=None, compiler=None):
        return SimpleNamespace(binary=binary)

    def request_open(self, options):
        self.opened.append(options)

    def describe(self):
        self.describes += 1
        if self.polls >= self.ready_after:
            status, monitor = "ready", None
        else:
            status = "analyzing"
            monitor = FakeAnalysisMonitor(
                f"Stack FUN_{self.polls}", self.polls * 10, 100, analyzer="Stack",
                started=self.polls + 1, tracked=self.ready_after + 1, address="140001000")
        return {"binary": "fw.bin", "status": status, "error": None, "project_dir": None,
                "project_name": None, "temporary_project": False,
                "progress": progress_info(status, monitor, lambda text: text)}


class ScriptedBackend:
    def __init__(self, session):
        self.session = session

    def wait_ready(self, timeout):
        self.session.polls += 1
        return self.session.polls >= self.session.ready_after


@pytest.fixture
def fast(monkeypatch):
    monkeypatch.setattr(server_module, "PROGRESS_INTERVAL", 0.0)
    monkeypatch.setattr(server_module, "WAIT_POLL", 0.01)


def scripted_server(ready_after):
    session = ScriptedSession(ready_after)
    mcp = create_server(ScriptedBackend(session), capabilities=set(), headless=session)
    return session, mcp


async def call_with_client(mcp, tool, arguments, progress_callback=None):
    async with create_connected_server_and_client_session(mcp) as client:
        return await client.call_tool(tool, arguments, progress_callback=progress_callback)


def test_a_client_with_a_progress_token_hears_about_the_wait(fast, tmp_path):
    binary = tmp_path / "fw.bin"
    binary.write_bytes(b"x")
    session, mcp = scripted_server(ready_after=6)
    heard = []

    async def on_progress(progress, total, message):
        heard.append((progress, total, message))

    result = asyncio.run(call_with_client(
        mcp, "open_binary", {"path": str(binary), "wait_seconds": 30}, on_progress))
    assert not result.isError
    assert result.structuredContent["status"] == "ready"
    assert len(heard) >= 3
    values = [progress for progress, _, _ in heard]
    assert values == sorted(values) and len(set(values)) == len(values)  # strictly increasing
    assert all(total == 4.0 for _, total, _ in heard)
    assert "analyzer" in heard[0][2] and "at 140001000" in heard[0][2]
    assert heard[-1][0] == 4.0 and heard[-1][2].startswith("ready")


def test_without_a_progress_token_nothing_is_sent_and_the_tool_works(fast, tmp_path):
    binary = tmp_path / "fw.bin"
    binary.write_bytes(b"x")
    session, mcp = scripted_server(ready_after=5)
    result = asyncio.run(call_with_client(mcp, "ghidra_status", {"wait_seconds": 30}))
    assert not result.isError
    assert result.structuredContent["status"] == "ready"
    assert result.structuredContent["progress"]["step"] == 4


def test_ghidra_status_without_wait_returns_the_current_progress_at_once():
    session, mcp = scripted_server(ready_after=100)
    result = asyncio.run(call_with_client(mcp, "ghidra_status", {}))
    progress = result.structuredContent["progress"]
    assert progress["phase"] == "analyzing" and progress["analyzers_enabled"] == 101
    assert session.describes == 1 and session.polls == 0


def test_the_published_schema_accepts_every_progress_the_status_can_carry():
    session, mcp = scripted_server(ready_after=3)
    for polls in range(4):
        session.polls = polls
        check_output(mcp, "ghidra_status", session.describe())
    for status in LOAD_STEPS + ("queued", "no program", "failed", "ready"):
        check_output(mcp, "ghidra_status", {
            "binary": None, "status": status, "error": None, "project_dir": None,
            "project_name": None, "temporary_project": False, "progress": progress_info(status)})


def test_the_wait_does_not_block_the_event_loop(fast, tmp_path):
    """While open_binary waits, other requests on the same loop still run."""
    binary = tmp_path / "fw.bin"
    binary.write_bytes(b"x")
    session, mcp = scripted_server(ready_after=40)

    async def scenario():
        ticks = 0
        async with create_connected_server_and_client_session(mcp) as client:
            async with anyio.create_task_group() as tg:
                async def waiter():
                    await client.call_tool("open_binary", {"path": str(binary), "wait_seconds": 30})

                tg.start_soon(waiter)
                for _ in range(10):
                    await anyio.sleep(0.005)
                    ticks += 1
        return ticks

    assert asyncio.run(scenario()) == 10
