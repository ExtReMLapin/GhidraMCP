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


RE_READ_TOOLS = ("get_comments", "list_symbols", "get_call_graph", "get_function_variables",
                 "list_jump_tables")
# (destructive, idempotent) of the reverse-engineering write tools.
RE_WRITE_HINTS = {
    "disassemble_at": (False, True),
    "set_register_value": (True, True),
    "set_comment": (True, True),
    "create_label": (False, False),
    "delete_label": (True, False),
    "set_function_attributes": (True, True),
    "add_reference": (False, True),
    "remove_reference": (True, False),
}


def test_reverse_engineering_read_tools_are_read_only_and_survive_read_only_mode(writable, readonly):
    for name in RE_READ_TOOLS:
        assert name in readonly, name
        assert writable[name].annotations.readOnlyHint is True, name
        assert writable[name].title, name


def test_reverse_engineering_write_tools_hints_and_removal_by_read_only(writable, readonly):
    for name, (destructive, idempotent) in RE_WRITE_HINTS.items():
        assert name not in readonly, name
        ann = writable[name].annotations
        assert ann.readOnlyHint is False, name
        assert (ann.destructiveHint, ann.idempotentHint) == (destructive, idempotent), name


def test_reverse_engineering_tool_titles(writable):
    assert writable["disassemble_at"].title == "Disassemble at"
    assert writable["get_call_graph"].title == "Get call graph"
    assert writable["list_jump_tables"].title == "List jump tables"


def test_every_new_tool_documents_itself(writable):
    for name in (*RE_READ_TOOLS, *RE_WRITE_HINTS):
        assert len(writable[name].description) > 80, name


def test_big_new_outputs_raise_the_client_result_size_limit(writable):
    for name in ("get_call_graph", "list_symbols"):
        assert writable[name].meta["anthropic/maxResultSizeChars"] == MAX_RESULT_SIZE_CHARS


# ---- second batch of reverse-engineering tools (tools_re2.py) -----------------------------------

RE2_READ_TOOLS = ("undo_status", "search_instructions", "get_pcode", "list_bookmarks",
                  "list_equates", "list_relocations", "list_entry_points")
# (destructive, idempotent) of the write tools of the second batch.
RE2_WRITE_HINTS = {
    "undo": (True, False),
    "redo": (True, False),
    "create_memory_block": (False, False),
    "set_block_permissions": (True, True),
    "set_image_base": (True, True),
    "set_bookmark": (True, True),
    "delete_bookmark": (True, False),
    "set_equate": (True, True),
    "clear_equate": (True, False),
    "assemble_at": (True, True),
    "reanalyze": (True, True),
}


def test_second_batch_read_tools_are_read_only_and_survive_read_only_mode(writable, readonly):
    for name in RE2_READ_TOOLS:
        assert name in readonly, name
        assert writable[name].annotations.readOnlyHint is True, name
        assert writable[name].title, name


def test_second_batch_write_tools_hints_and_removal_by_read_only(writable, readonly):
    for name, (destructive, idempotent) in RE2_WRITE_HINTS.items():
        assert name not in readonly, name
        ann = writable[name].annotations
        assert ann.readOnlyHint is False, name
        assert ann.openWorldHint is False, name
        assert (ann.destructiveHint, ann.idempotentHint) == (destructive, idempotent), name


def test_second_batch_hints_are_the_ones_the_server_uses():
    for name, hints in RE2_WRITE_HINTS.items():
        assert WRITE_HINTS[name] == hints, name


def test_second_batch_titles_and_documentation(writable):
    assert writable["undo_status"].title == "Undo status"
    assert writable["create_memory_block"].title == "Create memory block"
    assert writable["assemble_at"].title == "Assemble at"
    assert writable["get_pcode"].title == "Get pcode"
    for name in (*RE2_READ_TOOLS, *RE2_WRITE_HINTS):
        assert len(writable[name].description) > 80, name


def test_second_batch_undo_documents_the_shared_gui_stack(writable):
    for name in ("undo", "redo", "undo_status"):
        assert "GUI" in writable[name].description, name


def test_second_batch_large_outputs_raise_the_client_result_size_limit(writable):
    for name in ("search_instructions", "get_pcode", "list_relocations", "list_bookmarks"):
        assert name in LARGE_OUTPUT_TOOLS
        assert writable[name].meta["anthropic/maxResultSizeChars"] == MAX_RESULT_SIZE_CHARS
