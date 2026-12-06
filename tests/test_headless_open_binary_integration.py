"""open_binary against a real headless Ghidra (no --binary, persistent projects).

Skipped unless GHIDRA_INSTALL_DIR is set and the extension jar exists (see
test_headless_integration.py for how the jar is found).
"""

import asyncio
import json
import os
import re
import threading
import time
from pathlib import Path

import pytest
from schema_check import check_output

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
GHIDRA = os.environ.get("GHIDRA_INSTALL_DIR")
JAR = Path(os.environ.get("GHIDRA_MCP_EXTENSION_JAR", ROOT / "extension/build/libs/GhidraMCP.jar"))

pytestmark = [
    pytest.mark.ghidra,
    pytest.mark.skipif(not GHIDRA, reason="GHIDRA_INSTALL_DIR not set"),
    pytest.mark.skipif(not JAR.is_file(), reason=f"extension jar not built: {JAR}"),
]

ELF = FIXTURES / "sample_x86_64.elf"
PE = FIXTURES / "sample_x86_64.exe"


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        check_output(mcp, tool, result[1])  # the real answer must match the published schema
        return result[1]
    return json.loads(result[0].text)


def functions(mcp) -> dict[str, str]:
    return {f["name"]: f["address"] for f in call(mcp, "list_functions", limit=2000)["items"]}


@pytest.fixture(scope="module")
def dynamic(tmp_path_factory):
    pytest.importorskip("pyghidra")
    from ghidra_mcp.backend import DeferredBackend
    from ghidra_mcp.headless import HeadlessOptions, HeadlessSession
    from ghidra_mcp.server import create_server

    projects = tmp_path_factory.mktemp("projects")
    backend = DeferredBackend(5, 120, wait_timeout=1)
    session = HeadlessSession(
        HeadlessOptions(binary=None, ghidra_install_dir=Path(GHIDRA), extension_jar=JAR), backend
    )
    session.projects_root = projects
    session.start()
    runner = threading.Thread(target=session.run, daemon=True)
    runner.start()
    mcp = create_server(backend, capabilities=set(), headless=session)
    try:
        yield mcp, projects, tmp_path_factory
    finally:
        session.request_stop()
        runner.join(60)
        session.close()


def project_dirs(projects: Path) -> list[str]:
    return sorted(p.name for p in projects.glob("*.gpr"))


def open_and_wait(mcp, path: Path) -> dict:
    return call(mcp, "open_binary", path=str(path), wait_seconds=300)


def test_nothing_is_open_at_start(dynamic):
    mcp, _, _ = dynamic
    assert call(mcp, "ghidra_status")["status"] == "no program"


def test_open_binary_imports_and_analyzes(dynamic):
    mcp, projects, _ = dynamic
    info = open_and_wait(mcp, ELF)
    assert info["status"] == "ready"
    assert call(mcp, "get_program_info")["name"] == ELF.name
    assert len(project_dirs(projects)) == 1
    assert project_dirs(projects)[0].startswith("sample_x86_64_")
    assert len(functions(mcp)) > 0


def test_opening_another_binary_switches_the_program(dynamic):
    mcp, projects, _ = dynamic
    assert open_and_wait(mcp, PE)["status"] == "ready"
    assert call(mcp, "get_program_info")["name"] == PE.name
    assert len(project_dirs(projects)) == 2


def test_reopening_reuses_the_project_and_keeps_renames(dynamic):
    mcp, projects, _ = dynamic
    assert open_and_wait(mcp, ELF)["status"] == "ready"
    name, address = next(iter(functions(mcp).items()))
    call(mcp, "rename_function_by_address", function_address=address, new_name="mcp_kept_name")
    assert call(mcp, "save_program")["saved"] is True

    assert open_and_wait(mcp, PE)["status"] == "ready"
    assert open_and_wait(mcp, ELF)["status"] == "ready"
    assert "mcp_kept_name" in functions(mcp)
    assert len(project_dirs(projects)) == 2  # no third project for the same content


def test_content_decides_the_project_not_the_path(dynamic):
    mcp, projects, factory = dynamic
    patched = factory.mktemp("patched") / ELF.name
    patched.write_bytes(ELF.read_bytes())
    assert open_and_wait(mcp, patched)["status"] == "ready"
    assert len(project_dirs(projects)) == 2  # same content at another path: same project

    patched.write_bytes(ELF.read_bytes() + b"\x00" * 16)  # patched in place
    assert open_and_wait(mcp, patched)["status"] == "ready"
    assert len(project_dirs(projects)) == 3


def test_opening_while_a_load_is_in_flight_ends_on_the_last_request(dynamic):
    mcp, _, factory = dynamic
    fresh = factory.mktemp("inflight") / "fresh.elf"
    fresh.write_bytes(ELF.read_bytes() + b"\x01" * 8)
    first = call(mcp, "open_binary", path=str(fresh), wait_seconds=0)
    assert first["status"] != "failed"
    assert open_and_wait(mcp, PE)["status"] == "ready"
    assert call(mcp, "get_program_info")["name"] == PE.name
    # the abandoned load must not poison later opens of the same content
    assert open_and_wait(mcp, fresh)["status"] == "ready"
    assert len(functions(mcp)) > 0


PROGRESS_KEYS = {"phase", "step", "steps", "message", "current", "maximum", "percent", "analyzer",
                 "analyzers_started", "analyzers_enabled", "address"}


def test_status_progress_while_a_binary_loads(dynamic):
    """Samples ghidra_status during a real import and analysis (about 30 s for this PE), then
    checks the shape of every sample. How many samples show what depends on timing, so only
    what must hold for every sample is asserted, plus a message at least once."""
    mcp, _, factory = dynamic
    fresh = factory.mktemp("progress") / "fresh.exe"
    fresh.write_bytes(PE.read_bytes() + b"" * 8)  # new content: nothing is reused
    started = time.monotonic()
    call(mcp, "open_binary", path=str(fresh), wait_seconds=0)
    samples = []
    while True:
        info = call(mcp, "ghidra_status")
        samples.append(info)
        if info["status"] in ("ready", "failed") or time.monotonic() - started > 300:
            break
        time.sleep(0.1)
    assert samples[-1]["status"] == "ready"

    steps = [s["progress"]["step"] for s in samples]
    assert steps == sorted(steps), "the step never goes back during one load"
    for sample in samples:
        progress = sample["progress"]
        assert set(progress) == PROGRESS_KEYS
        assert progress["phase"] == sample["status"] or sample["status"] == "ready"
        assert progress["steps"] == 4 and 0 <= progress["step"] <= 4
        if progress["percent"] is not None:
            assert 0 <= progress["percent"] <= 100
            assert progress["maximum"] and progress["current"] is not None
        if progress["analyzers_started"] is not None:
            assert 0 <= progress["analyzers_started"] <= progress["analyzers_enabled"]
        if progress["address"] is not None:
            assert re.fullmatch(r"[0-9a-fA-F]+", progress["address"])

    final = samples[-1]["progress"]
    assert (final["phase"], final["step"]) == ("ready", 4)
    assert final["message"] is None and final["percent"] is None

    if time.monotonic() - started > 3:  # a load too fast to sample proves nothing about messages
        assert any(s["progress"]["message"] for s in samples)
        analyzing = [s["progress"] for s in samples if s["progress"]["phase"] == "analyzing"]
        if len(analyzing) > 5:
            assert any(p["analyzers_enabled"] for p in analyzing)


def test_progress_monitor_reads_analyzers_and_addresses_from_messages(dynamic):
    """The Java monitor, driven by hand the way Ghidra drives it during an analysis."""
    import jpype

    monitor = jpype.JClass("com.lauriewired.ghidramcp.headless.ProgressMonitor")(True)
    assert monitor.getProgress() == -1 and monitor.getMaximum() == 0 and monitor.getMessage() is None
    assert monitor.getAnalyzer() is None and monitor.getAddress() is None

    monitor.trackAnalyzers(jpype.JArray(jpype.JString)(["Disassemble Entry Points", "Stack"]))
    assert monitor.getAnalyzersTracked() == 2 and monitor.getAnalyzersStarted() == 0

    monitor.setMessage("Disassemble Entry Points")  # what AnalysisScheduler.runAnalyzer sends
    monitor.initialize(5000)
    monitor.setProgress(500)
    assert (monitor.getAnalyzer(), monitor.getAnalyzersStarted()) == ("Disassemble Entry Points", 1)
    assert (monitor.getProgress(), monitor.getMaximum()) == (500, 5000)
    assert monitor.getAddress() is None

    for message, expected in [
        ("Setting PRE comments at 140001000", "140001000"),
        ("Decompiling FUN_14000a1b0", "14000a1b0"),
        ("Creating String at 0x14002F248.", "14002F248"),
        ("Disassembled  16 K", "14002F248"),  # no address: the last one stays
        ("Finding function locations...", "14002F248"),
        ("deadbeef is just a word, 12345 is short", "14002F248"),  # no digit / too short
        ("Searching 152360 items", "152360"),  # decimal-looking: Python checks it against memory
        ("FUN_1400a1b0c_extra 140", "1400a1b0c"),
    ]:
        monitor.setMessage(message)
        assert monitor.getAddress() == expected, message

    monitor.setMessage("Stack")  # the next analyzer: the cursor starts over
    assert monitor.getAddress() is None
    assert (monitor.getAnalyzer(), monitor.getAnalyzersStarted()) == ("Stack", 2)
    monitor.setMessage("Disassemble Entry Points")  # again: still two distinct analyzers
    assert monitor.getAnalyzersStarted() == 2

    monitor.setMaximum(100)  # a smaller maximum caps the progress, like Ghidra's own monitor
    assert monitor.getProgress() == 100
    monitor.incrementProgress(-1)
    assert monitor.getProgress() == 99
    monitor.cancel()
    assert monitor.isCancelled()
