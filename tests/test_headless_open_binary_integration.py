"""open_binary against a real headless Ghidra (no --binary, persistent projects).

Skipped unless GHIDRA_INSTALL_DIR is set and the extension jar exists (see
test_headless_integration.py for how the jar is found).
"""

import asyncio
import json
import os
import threading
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
