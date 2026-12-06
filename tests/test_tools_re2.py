"""The second batch of reverse-engineering tools, against a fake backend: registration, the
--read-only cut-off, the parameters sent to the backend and the checks made before it."""

import asyncio
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp import tools_re2
from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import create_server

RE2_READ_TOOLS = {
    "undo_status", "search_instructions", "get_pcode", "list_bookmarks", "list_equates",
    "list_relocations", "list_entry_points",
}
RE2_WRITE_TOOLS = {
    "undo", "redo", "create_memory_block", "set_block_permissions", "set_image_base",
    "set_bookmark", "delete_bookmark", "set_equate", "clear_equate", "assemble_at", "reanalyze",
}


def tool_names(mcp) -> set[str]:
    return {t.name for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


def test_tool_tables_match_the_registered_tools():
    assert set(tools_re2.WRITE_HINTS) == RE2_WRITE_TOOLS
    assert tools_re2.LARGE_OUTPUT_TOOLS <= RE2_READ_TOOLS


@pytest.mark.parametrize("read_only", [False, True])
def test_read_tools_survive_read_only_and_write_tools_do_not(read_only):
    names = tool_names(create_server(GhidraBackend("http://127.0.0.1:1/"), read_only=read_only))
    assert RE2_READ_TOOLS <= names
    assert (RE2_WRITE_TOOLS <= names) is (not read_only)
    if read_only:
        assert not RE2_WRITE_TOOLS & names


WRITE_CALLS = [
    ("undo", {}),
    ("redo", {"count": 2}),
    ("create_memory_block", {"name": "ram", "start": "0x20000000", "size": 16}),
    ("set_block_permissions", {"name": "ram", "permissions": "r-x"}),
    ("set_image_base", {"address": "0x10000"}),
    ("set_bookmark", {"address": "0x1", "comment": "x"}),
    ("delete_bookmark", {"address": "0x1"}),
    ("set_equate", {"address": "0x1", "operand_index": 1, "name": "X", "value": 3}),
    ("clear_equate", {"address": "0x1"}),
    ("assemble_at", {"address": "0x1", "instruction": "nop"}),
    ("reanalyze", {}),
]


@pytest.mark.parametrize("tool,args", WRITE_CALLS)
def test_write_tools_are_refused_in_read_only_mode_before_any_request(fake_backend, tool, args):
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    with pytest.raises(ToolError, match="Unknown tool"):
        asyncio.run(mcp.call_tool(tool, args))
    assert fake_backend.requests == []


def test_every_write_call_is_covered():
    assert {tool for tool, _ in WRITE_CALLS} == RE2_WRITE_TOOLS


# ---- parameters forwarded to the backend --------------------------------------------------------


def requests_of(fake):
    return [(m, p, params) for m, p, params in fake.requests]


def test_undo_tools_forward_parameters(fake_backend):
    fake_backend.ok("/undo_status", {"can_undo": True})
    fake_backend.ok("/undo", {"steps": []})
    fake_backend.ok("/redo", {"steps": []})
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "undo_status") == {"can_undo": True}
    call(mcp, "undo")
    call(mcp, "undo", count=3, expected_step="Write bytes")
    call(mcp, "redo", count=2)
    assert requests_of(fake_backend) == [
        ("GET", "/undo_status", {}),
        ("POST", "/undo", {"count": "1"}),
        ("POST", "/undo", {"count": "3", "expected": "Write bytes"}),
        ("POST", "/redo", {"count": "2"}),
    ]


def test_memory_map_tools_forward_parameters(fake_backend):
    for path in ("/create_memory_block", "/set_block_permissions", "/set_image_base"):
        fake_backend.ok(path, {})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "create_memory_block", name="mmio", start="0x40000000", size=4096,
         initialized=False, volatile=True)
    call(mcp, "create_memory_block", name="ram", start="0x20000000", size=0x100,
         permissions="rwx", fill_byte=255)
    call(mcp, "set_block_permissions", name="ram", permissions="r--")
    call(mcp, "set_block_permissions", name="mmio", volatile=False)
    call(mcp, "set_image_base", address="0x10000")
    assert requests_of(fake_backend) == [
        ("POST", "/create_memory_block", {"name": "mmio", "start": "0x40000000", "size": "4096",
                                          "permissions": "rw", "initialized": "False",
                                          "volatile": "True"}),
        ("POST", "/create_memory_block", {"name": "ram", "start": "0x20000000", "size": "256",
                                          "permissions": "rwx", "initialized": "True",
                                          "fill_byte": "255", "volatile": "False"}),
        ("POST", "/set_block_permissions", {"name": "ram", "permissions": "r--"}),
        ("POST", "/set_block_permissions", {"name": "mmio", "volatile": "False"}),
        ("POST", "/set_image_base", {"address": "0x10000"}),
    ]


def test_set_block_permissions_needs_something_to_change(fake_backend):
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="INVALID_PARAMETER"):
        asyncio.run(mcp.call_tool("set_block_permissions", {"name": "ram"}))
    assert fake_backend.requests == []


def test_search_instructions_forwards_parameters_and_needs_a_filter(fake_backend):
    page = {"items": [], "total": 0, "truncated": False}
    fake_backend.ok("/search_instructions", page)
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    assert call(mcp, "search_instructions", mnemonic="j*", offset=5, limit=7) == page
    call(mcp, "search_instructions", operand_regex="RAX,\\[", scalar=-1, start="0x1000",
         end="0x2000")
    assert requests_of(fake_backend) == [
        ("GET", "/search_instructions", {"mnemonic": "j*", "offset": "5", "limit": "7"}),
        ("GET", "/search_instructions", {"operand_regex": "RAX,\\[", "scalar": "-1",
                                         "start": "0x1000", "end": "0x2000", "offset": "0",
                                         "limit": "100"}),
    ]
    with pytest.raises(ToolError, match="at least one of mnemonic"):
        asyncio.run(mcp.call_tool("search_instructions", {}))
    assert len(fake_backend.requests) == 2
    # scalar 0 is a real filter, not an absent one
    call(mcp, "search_instructions", scalar=0)
    assert fake_backend.requests[-1][2]["scalar"] == "0"


def test_get_pcode_forwards_level_and_rejects_unknown_levels(fake_backend):
    fake_backend.ok("/pcode", {"ops": []})
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    call(mcp, "get_pcode", address="0x401000")
    call(mcp, "get_pcode", address="0x401000", level="high")
    assert requests_of(fake_backend) == [
        ("GET", "/pcode", {"address": "0x401000", "level": "raw"}),
        ("GET", "/pcode", {"address": "0x401000", "level": "high"}),
    ]
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("get_pcode", {"address": "0x1", "level": "mid"}))
    assert len(fake_backend.requests) == 2


def test_bookmark_and_equate_tools_forward_parameters(fake_backend):
    for path in ("/bookmarks", "/equates", "/set_bookmark", "/delete_bookmark", "/set_equate",
                 "/clear_equate"):
        fake_backend.ok(path, {})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "list_bookmarks")
    call(mcp, "list_bookmarks", type="Warning", category="crypto", offset=2, limit=5)
    call(mcp, "set_bookmark", address="0x1000", comment="check this")
    call(mcp, "set_bookmark", address="0x1000", comment="bad", type="Error", category="crypto")
    call(mcp, "delete_bookmark", address="0x1000")
    call(mcp, "delete_bookmark", address="0x1000", type="Error", category="crypto")
    call(mcp, "list_equates", address="0x1000", limit=10)
    call(mcp, "set_equate", address="0x1000", operand_index=1, name="EINVAL", value=22)
    call(mcp, "set_equate", address="0x1000", operand_index=0, name="NEG", value=-1)
    call(mcp, "clear_equate", address="0x1000")
    call(mcp, "clear_equate", address="0x1000", operand_index=1, name="EINVAL")
    assert requests_of(fake_backend) == [
        ("GET", "/bookmarks", {"offset": "0", "limit": "100"}),
        ("GET", "/bookmarks", {"type": "Warning", "category": "crypto", "offset": "2",
                               "limit": "5"}),
        # An empty category is sent as an empty form field, which the fake backend drops.
        ("POST", "/set_bookmark", {"address": "0x1000", "comment": "check this", "type": "Note"}),
        ("POST", "/set_bookmark", {"address": "0x1000", "comment": "bad", "type": "Error",
                                   "category": "crypto"}),
        ("POST", "/delete_bookmark", {"address": "0x1000", "type": "Note"}),
        ("POST", "/delete_bookmark", {"address": "0x1000", "type": "Error",
                                      "category": "crypto"}),
        ("GET", "/equates", {"address": "0x1000", "offset": "0", "limit": "10"}),
        ("POST", "/set_equate", {"address": "0x1000", "operand_index": "1", "name": "EINVAL",
                                 "value": "22"}),
        ("POST", "/set_equate", {"address": "0x1000", "operand_index": "0", "name": "NEG",
                                 "value": "-1"}),
        ("POST", "/clear_equate", {"address": "0x1000", "operand_index": "0"}),
        ("POST", "/clear_equate", {"address": "0x1000", "operand_index": "1", "name": "EINVAL"}),
    ]


def test_relocation_entry_point_and_pagination_forwarding(fake_backend):
    fake_backend.ok("/relocations", {"items": []})
    fake_backend.ok("/entry_points", {"items": []})
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    call(mcp, "list_relocations", offset=10, limit=20)
    call(mcp, "list_entry_points")
    assert requests_of(fake_backend) == [
        ("GET", "/relocations", {"offset": "10", "limit": "20"}),
        ("GET", "/entry_points", {"offset": "0", "limit": "100"}),
    ]


def test_assemble_at_forwards_parameters_and_checks_hex_locally(fake_backend):
    fake_backend.ok("/assemble_at", {"bytes": "90"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "assemble_at", address="0x1000", instruction="nop")
    call(mcp, "assemble_at", address="0x1000", instruction="movs r0,#1", dry_run=False,
         expected="00 bf", mode="thumb")
    assert requests_of(fake_backend) == [
        ("POST", "/assemble_at", {"address": "0x1000", "instruction": "nop", "dry_run": "True"}),
        ("POST", "/assemble_at", {"address": "0x1000", "instruction": "movs r0,#1",
                                  "dry_run": "False", "expected": "00 bf", "mode": "thumb"}),
    ]
    with pytest.raises(ToolError, match="INVALID_PARAMETER"):
        asyncio.run(mcp.call_tool("assemble_at", {"address": "0x1", "instruction": "nop",
                                                  "expected": "zz"}))
    with pytest.raises(ToolError):  # the mode is a schema enum
        asyncio.run(mcp.call_tool("assemble_at", {"address": "0x1", "instruction": "nop",
                                                  "mode": "mips"}))
    assert len(fake_backend.requests) == 2


def test_reanalyze_forwards_parameters(fake_backend):
    fake_backend.ok("/reanalyze", {"completed": True})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "reanalyze")
    call(mcp, "reanalyze", start="0x1000", end="0x1fff", timeout_seconds=60)
    assert requests_of(fake_backend) == [
        ("POST", "/reanalyze", {"timeout_seconds": "30"}),
        ("POST", "/reanalyze", {"start": "0x1000", "end": "0x1fff", "timeout_seconds": "60"}),
    ]


@pytest.mark.parametrize("tool,args,code", [
    ("undo", {"count": 99}, "INVALID_PARAMETER"),
    ("undo", {"expected_step": "Analyze"}, "CONFLICT"),
    ("create_memory_block", {"name": "ram", "start": "0x20000000", "size": 16}, "NAME_CONFLICT"),
    ("assemble_at", {"address": "0x1", "instruction": "bogus"}, "ASSEMBLY_FAILED"),
    ("reanalyze", {}, "CONFLICT"),
])
def test_backend_errors_become_tool_errors(fake_backend, tool, args, code):
    fake_backend.fail("/" + tool, 409, code, "backend said no")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match=code):
        asyncio.run(mcp.call_tool(tool, args))
