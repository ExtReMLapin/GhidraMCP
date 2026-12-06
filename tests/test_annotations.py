"""Every tool carries a title and ToolAnnotations that match the --read-only policy."""

import asyncio
from types import SimpleNamespace

import pytest

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import (
    LARGE_OUTPUT_TOOLS,
    MAX_RESULT_SIZE_CHARS,
    WRITE_HINTS,
    create_server,
)

# Headless tools are registered outside the read/write split of the listing tools.
HEADLESS_TOOLS = {"open_binary", "ghidra_status", "save_program"}


def tools(mcp) -> dict:
    return {t.name: t for t in asyncio.run(mcp.list_tools())}


class _Session:
    dynamic = True
    open_roots: list = []


def build(read_only: bool, headless: bool = False):
    session = _Session() if headless else None
    backend = SimpleNamespace(status="ready", wait_ready=lambda timeout: True) if headless else GhidraBackend()
    return create_server(backend, capabilities=None, read_only=read_only, headless=session)


@pytest.fixture(scope="module")
def writable():
    return tools(build(read_only=False, headless=True))


@pytest.fixture(scope="module")
def readonly():
    return tools(build(read_only=True, headless=True))


def test_every_tool_has_a_title_and_annotations(writable):
    for name, tool in writable.items():
        assert tool.title, name
        assert tool.annotations is not None, name
        assert tool.annotations.openWorldHint is False, name
        assert tool.annotations.readOnlyHint is not None, name


def test_read_only_flag_matches_the_read_only_cut_off(writable, readonly):
    """Tools kept by --read-only are annotated read-only; tools it removes are not.

    open_binary survives --read-only but writes project files, so it is the one exception."""
    removed = set(writable) - set(readonly)
    assert removed, "--read-only must remove something"
    for name in removed:
        assert writable[name].annotations.readOnlyHint is False, name
    for name, tool in readonly.items():
        if name == "open_binary":
            assert tool.annotations.readOnlyHint is False
        else:
            assert tool.annotations.readOnlyHint is True, name


def test_write_tools_declare_destructive_and_idempotent_hints(writable):
    for name, tool in writable.items():
        if tool.annotations.readOnlyHint:
            continue
        assert tool.annotations.destructiveHint is not None, name
        assert tool.annotations.idempotentHint is not None, name


def test_additive_tools_are_not_destructive_and_deletes_are(writable):
    assert writable["create_function"].annotations.destructiveHint is False
    assert writable["add_struct_field"].annotations.destructiveHint is False
    for name in ("delete_data_type", "delete_struct_field", "delete_enum_value", "write_bytes"):
        assert writable[name].annotations.destructiveHint is True, name
    assert writable["write_bytes"].annotations.idempotentHint is True
    assert writable["delete_data_type"].annotations.idempotentHint is False


def test_headless_tools_hints(writable):
    assert writable["ghidra_status"].annotations.readOnlyHint is True
    for name in ("open_binary", "save_program"):
        assert writable[name].annotations.readOnlyHint is False
        assert writable[name].annotations.destructiveHint is False
        assert writable[name].annotations.idempotentHint is True


def test_hint_tables_only_name_existing_write_tools(writable):
    for name in WRITE_HINTS:
        assert name in writable, name
        assert writable[name].annotations.readOnlyHint is False, name
    for name in LARGE_OUTPUT_TOOLS:
        assert name in writable, name
        assert writable[name].annotations.readOnlyHint is True, name


def test_large_output_tools_raise_the_client_result_size_limit(writable):
    for name, tool in writable.items():
        meta = tool.meta or {}
        if name in LARGE_OUTPUT_TOOLS:
            assert meta.get("anthropic/maxResultSizeChars") == MAX_RESULT_SIZE_CHARS, name
        else:
            assert "anthropic/maxResultSizeChars" not in meta, name


def test_titles_are_readable(writable):
    assert writable["get_program_info"].title == "Get program info"
    assert writable["open_binary"].title == "Open binary"
