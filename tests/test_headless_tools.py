"""open_binary / ghidra_status / save_program, without a JVM (the session is a stand-in)."""

import asyncio
import concurrent.futures
import json
import os
from types import SimpleNamespace

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.headless import HeadlessOptions, HeadlessSession, file_digest
from ghidra_mcp.server import create_server


def tool_names(mcp) -> set[str]:
    return {t.name for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


class FakeSession:
    """The part of HeadlessSession the MCP tools use."""

    def __init__(self, dynamic=True, open_roots=(), save_result=None):
        self.dynamic = dynamic
        self.open_roots = list(open_roots)
        self.opened = []
        self.save_result = save_result
        self.status = "ready"

    def options_for(self, binary, analyze=True, language=None, compiler=None):
        return SimpleNamespace(binary=binary, analyze=analyze, language=language, compiler=compiler)

    def request_open(self, options):
        self.opened.append(options)

    def describe(self):
        return {"binary": str(self.opened[-1].binary) if self.opened else None,
                "status": self.status, "error": None}

    def save_program(self):
        return {"saved": True}

    def call_on_main(self, fn):
        future = concurrent.futures.Future()
        if self.save_result == "timeout":
            return future  # never completes
        future.set_result(fn())
        return future


class FakeBackendStatus:
    def __init__(self, status="ready"):
        self.status = status

    def wait_ready(self, timeout):
        return self.status in ("ready", "failed")


def server(session, read_only=False, status="ready"):
    return create_server(FakeBackendStatus(status), capabilities=set(), read_only=read_only,
                         headless=session)


@pytest.fixture
def binary(tmp_path):
    path = tmp_path / "samples" / "fw.bin"
    path.parent.mkdir()
    path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    return path


def test_dynamic_session_offers_the_three_tools():
    names = tool_names(server(FakeSession()))
    assert {"open_binary", "ghidra_status", "save_program"} <= names


def test_pinned_binary_keeps_upstream_behaviour_without_open_binary():
    names = tool_names(server(FakeSession(dynamic=False)))
    assert "open_binary" not in names
    assert {"ghidra_status", "save_program"} <= names


def test_read_only_has_no_save_program_but_keeps_open_binary():
    names = tool_names(server(FakeSession(), read_only=True))
    assert "save_program" not in names
    assert {"open_binary", "ghidra_status"} <= names


def test_no_headless_tools_in_gui_mode():
    names = tool_names(create_server(GhidraBackend(), capabilities=set()))
    assert not {"open_binary", "ghidra_status", "save_program"} & names


def test_open_binary_requires_an_absolute_existing_file(binary):
    mcp = server(FakeSession())
    with pytest.raises(ToolError, match="absolute"):
        call(mcp, "open_binary", path="relative/fw.bin")
    with pytest.raises(ToolError, match="not found"):
        call(mcp, "open_binary", path=str(binary.parent / "missing.bin"))


def test_open_binary_forwards_the_request(binary):
    session = FakeSession()
    info = call(server(session), "open_binary", path=str(binary), analyze=False,
                language="ARM:LE:32:v7", compiler="default")
    assert info["status"] == "ready"
    (opened,) = session.opened
    assert opened.binary == binary.resolve()
    assert (opened.analyze, opened.language, opened.compiler) == (False, "ARM:LE:32:v7", "default")


def test_open_root_restricts_open_binary(binary, tmp_path):
    other = tmp_path / "elsewhere.bin"
    other.write_bytes(b"x")
    session = FakeSession(open_roots=[binary.parent.resolve()])
    mcp = server(session)
    call(mcp, "open_binary", path=str(binary))
    with pytest.raises(ToolError, match="outside the allowed"):
        call(mcp, "open_binary", path=str(other))
    assert [o.binary for o in session.opened] == [binary.resolve()]


def test_open_root_is_not_escaped_through_a_symlink(binary, tmp_path):
    secret = tmp_path / "secret.bin"
    secret.write_bytes(b"secret")
    link = binary.parent / "link.bin"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    session = FakeSession(open_roots=[binary.parent.resolve()])
    with pytest.raises(ToolError, match="outside the allowed"):
        call(server(session), "open_binary", path=str(link))
    assert session.opened == []


def test_open_roots_are_announced_to_the_model(binary):
    session = FakeSession(open_roots=[binary.parent.resolve()])
    assert str(binary.parent.resolve()) in server(session).instructions


def test_pinned_binary_does_not_get_headless_instructions():
    assert "open_binary" not in server(FakeSession(dynamic=False)).instructions


def test_save_program_waits_for_a_loaded_program():
    mcp = server(FakeSession(), status="analyzing")
    with pytest.raises(ToolError, match="Nothing to save yet"):
        call(mcp, "save_program")
    assert call(server(FakeSession()), "save_program") == {"saved": True}


def test_save_program_turns_a_busy_ghidra_into_a_tool_error(monkeypatch):
    real_result = concurrent.futures.Future.result

    def short_timeout(self, timeout=None):
        return real_result(self, 0.05)

    monkeypatch.setattr(concurrent.futures.Future, "result", short_timeout)
    with pytest.raises(ToolError, match="busy"):
        call(server(FakeSession(save_result="timeout")), "save_program")


# ---- project key ---------------------------------------------------------------------------


def make_session(tmp_path):
    backend = SimpleNamespace(status="no program")
    session = HeadlessSession(HeadlessOptions(binary=None), backend)
    session.projects_root = tmp_path / "projects"
    return session


def test_project_is_keyed_by_content_not_by_path(tmp_path):
    session = make_session(tmp_path)
    first = tmp_path / "a" / "fw.bin"
    first.parent.mkdir()
    first.write_bytes(b"firmware v1")
    moved = tmp_path / "b" / "fw.bin"
    moved.parent.mkdir()
    moved.write_bytes(b"firmware v1")
    name = session.options_for(first).project_name
    assert name.startswith("fw_")
    assert session.options_for(moved).project_name == name  # same content, other path

    first.write_bytes(b"firmware v2")  # patched in place
    assert session.options_for(first).project_name != name


def test_file_digest_is_stable_and_streamed(tmp_path):
    path = tmp_path / "big.bin"
    path.write_bytes(os.urandom(3 * (1 << 20) + 17))
    assert file_digest(path) == file_digest(path)
    assert len(file_digest(path, 20)) == 20


def test_dynamic_flag_follows_the_pinned_binary(tmp_path):
    backend = SimpleNamespace(status="no program")
    assert HeadlessSession(HeadlessOptions(binary=None), backend).dynamic is True
    pinned = tmp_path / "fw.bin"
    assert HeadlessSession(HeadlessOptions(binary=pinned), backend).dynamic is False
    assert HeadlessSession(HeadlessOptions(binary=None), backend).open_roots == []
