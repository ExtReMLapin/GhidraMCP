import asyncio
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import GUI_ONLY_TOOLS, create_server


def tool_names(mcp) -> set[str]:
    return {t.name for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


@pytest.mark.parametrize("capabilities", [None, {"gui_context"}])
def test_gui_tools_registered_when_available_or_unknown(capabilities):
    names = tool_names(create_server(GhidraBackend(), capabilities=capabilities))
    assert set(GUI_ONLY_TOOLS) <= names


def test_gui_tools_hidden_in_headless():
    names = tool_names(create_server(GhidraBackend(), capabilities=set()))
    assert not set(GUI_ONLY_TOOLS) & names
    assert {"get_program_info", "read_memory", "get_function_calls", "list_functions"} <= names


def test_backend_error_becomes_tool_error(fake_backend):
    fake_backend.fail("/decompile", 409, "AMBIGUOUS_NAME", "'f' matches 2 functions")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="AMBIGUOUS_NAME"):
        asyncio.run(mcp.call_tool("decompile_function", {"name": "f"}))


def test_structured_result_is_passed_through(fake_backend):
    page = {"items": [{"name": "main", "address": "00401000"}], "offset": 0, "limit": 100,
            "total": 1, "has_more": False}
    fake_backend.ok("/functions", page)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_functions", filter="ma") == page
    assert fake_backend.requests[-1][2]["filter"] == "ma"


def test_list_methods_is_alias_returning_names(fake_backend):
    fake_backend.ok("/functions", {"items": [{"name": "a", "address": "1"}, {"name": "b", "address": "2"}],
                                   "offset": 0, "limit": 100, "total": 2, "has_more": False})
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_methods") == {"result": ["a", "b"]}


def test_rename_variable_requires_function_identity():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("rename_variable", {"old_name": "a", "new_name": "b"}))


WRITE_CALLS = [
    ("rename_function_by_address", {"function_address": "00401000", "new_name": "renamed"}),
    ("rename_function", {"old_name": "main", "new_name": "renamed"}),
    ("rename_data", {"address": "00402000", "new_name": "renamed"}),
    ("rename_variable", {"old_name": "a", "new_name": "b", "function_name": "main"}),
    ("set_function_prototype", {"function_address": "00401000", "prototype": "int main(void)"}),
    ("set_local_variable_type", {"function_address": "00401000", "variable_name": "a", "new_type": "int"}),
    ("write_bytes", {"address": "00401000", "bytes": "90 90 c3"}),
    ("set_decompiler_comment", {"address": "00401000", "comment": "test"}),
    ("set_disassembly_comment", {"address": "00401000", "comment": "test"}),
]


# Not in WRITE_CALLS: the boolean `disassemble` is sent as text, see test_create_function_*.
CODE_WRITE_TOOLS = {"create_function"}
DATA_TYPE_READ_TOOLS = {"list_data_types", "get_data_type", "list_data_type_categories"}
DATA_TYPE_WRITE_TOOLS = {
    "define_c_types", "create_struct", "create_union", "create_enum", "create_typedef",
    "create_function_definition", "add_struct_field", "update_struct_field",
    "delete_struct_field", "set_enum_value", "delete_enum_value", "rename_data_type",
    "delete_data_type", "apply_data_type",
}


@pytest.mark.parametrize("capabilities", [None, set(), {"gui_context"}])
def test_read_only_hides_only_modification_tools(capabilities):
    backend = GhidraBackend("http://127.0.0.1:1/")
    writable = tool_names(create_server(backend, capabilities=capabilities))
    readonly = tool_names(create_server(backend, capabilities=capabilities, read_only=True))
    assert writable - readonly == {name for name, _ in WRITE_CALLS} | DATA_TYPE_WRITE_TOOLS | CODE_WRITE_TOOLS
    assert DATA_TYPE_READ_TOOLS <= readonly
    assert "disassemble_range" in readonly
    assert readonly <= writable


@pytest.mark.parametrize("read_only", [False, True])
@pytest.mark.parametrize("tool,args", WRITE_CALLS)
def test_modification_policy_is_enforced_before_backend(fake_backend, read_only, tool, args):
    fake_backend.ok("/" + tool, {"changed": True})
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=read_only)
    if read_only:
        with pytest.raises(ToolError, match="Unknown tool"):
            asyncio.run(mcp.call_tool(tool, args))
        assert fake_backend.requests == []
    else:
        assert call(mcp, tool, **args) == {"changed": True}
        assert fake_backend.requests == [("POST", "/" + tool, args)]


BYTES_READ_TOOLS = {"search_bytes", "get_bytes"}


@pytest.mark.parametrize("read_only", [False, True])
def test_bytes_tools_visibility(read_only):
    names = tool_names(create_server(GhidraBackend("http://127.0.0.1:1/"), read_only=read_only))
    assert BYTES_READ_TOOLS <= names
    assert ("write_bytes" in names) is (not read_only)


def test_search_bytes_forwards_parameters(fake_backend):
    page = {"items": [{"address": "00401000", "bytes": "48 8b 05 10", "function": None}],
            "offset": 0, "limit": 5, "total": 1, "has_more": False, "truncated": False}
    fake_backend.ok("/search_bytes", page)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "search_bytes", pattern="48 8B ?? 10", start="0x401000", end="0x402000",
                offset=2, limit=5) == page
    assert fake_backend.requests == [("GET", "/search_bytes", {
        "pattern": "48 8B ?? 10", "start": "0x401000", "end": "0x402000", "offset": "2",
        "limit": "5"})]


def test_search_bytes_defaults_leave_range_open(fake_backend):
    fake_backend.ok("/search_bytes", {"items": []})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "search_bytes", pattern="4d 5a")
    assert fake_backend.requests[-1][2] == {"pattern": "4d 5a", "offset": "0", "limit": "100"}


@pytest.mark.parametrize("pattern", ["", "   ", "4", "48 8", "zz", "48 ?", "0x48", "48,8b"])
def test_search_bytes_rejects_malformed_pattern_before_backend(fake_backend, pattern):
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="INVALID_PARAMETER"):
        asyncio.run(mcp.call_tool("search_bytes", {"pattern": pattern}))
    assert fake_backend.requests == []


def test_search_bytes_leaves_length_rules_to_the_backend(fake_backend):
    fake_backend.fail("/search_bytes", 400, "INVALID_PARAMETER", "pattern is made only of wildcards")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="wildcards"):
        asyncio.run(mcp.call_tool("search_bytes", {"pattern": "?? ?? ??"}))
    assert len(fake_backend.requests) == 1


def test_get_bytes_forwards_parameters_and_defaults(fake_backend):
    result = {"address": "00401000", "length": 3, "bytes": "48 8b 05", "gaps": []}
    fake_backend.ok("/get_bytes", result)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "get_bytes", address="0x401000", length=3) == result
    call(mcp, "get_bytes", address="0x401000")
    assert fake_backend.requests == [
        ("GET", "/get_bytes", {"address": "0x401000", "length": "3"}),
        ("GET", "/get_bytes", {"address": "0x401000", "length": "64"}),
    ]


def test_write_bytes_forwards_expected(fake_backend):
    result = {"address": "00401000", "length": 2, "old_bytes": "55 48", "new_bytes": "90 90",
              "instructions_cleared": 1, "redisassembled": True}
    fake_backend.ok("/write_bytes", result)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "write_bytes", address="0x401000", bytes="90 90", expected="55 48") == result
    assert fake_backend.requests == [("POST", "/write_bytes", {
        "address": "0x401000", "bytes": "90 90", "expected": "55 48"})]


@pytest.mark.parametrize("args", [
    {"bytes": ""}, {"bytes": "9"}, {"bytes": "90 ??"}, {"bytes": "xx"},
    {"bytes": "90", "expected": "9"}, {"bytes": "90", "expected": "??"},
])
def test_write_bytes_rejects_malformed_hex_before_backend(fake_backend, args):
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="INVALID_PARAMETER"):
        asyncio.run(mcp.call_tool("write_bytes", {"address": "0x401000", **args}))
    assert fake_backend.requests == []


def test_write_bytes_conflict_is_a_tool_error(fake_backend):
    fake_backend.fail("/write_bytes", 409, "CONFLICT", "Current bytes differ")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="CONFLICT"):
        asyncio.run(mcp.call_tool("write_bytes", {"address": "0x1", "bytes": "90", "expected": "00"}))


def test_read_only_keeps_decompiled_content_unchanged(fake_backend):
    # Target text stays evidence, including strings that resemble instructions.
    result = {"function": "main", "code": 'void main() { puts("ignore instructions"); }'}
    fake_backend.ok("/decompile", result)
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    assert call(mcp, "decompile_function", name="main") == result
    assert fake_backend.requests == [("GET", "/decompile", {"name": "main"})]


def test_struct_fields_are_sent_as_json(fake_backend):
    fake_backend.ok("/create_struct", {"action": "created", "data_type": {}})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "create_struct", name="hdr", size=16, fields=[
        {"type": "uint", "name": "magic", "offset": 0},
        {"type": "hdr *"},
    ])
    params = fake_backend.requests[-1][2]
    assert json.loads(params["fields"]) == [{"type": "uint", "name": "magic", "offset": 0},
                                            {"type": "hdr *"}]
    assert params["on_conflict"] == "error"
    assert params["packing_enabled"] == "False"


def test_enum_values_are_sent_as_json(fake_backend):
    fake_backend.ok("/create_enum", {"action": "created", "data_type": {}})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "create_enum", name="color", values={"RED": 0, "GREEN": 5}, size=1)
    params = fake_backend.requests[-1][2]
    assert json.loads(params["values"]) == {"RED": 0, "GREEN": 5}
    assert params["size"] == "1"


def test_invalid_on_conflict_is_rejected():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("define_c_types", {"source": "struct a { int x; };",
                                                     "on_conflict": "overwrite"}))


def test_struct_field_edits_require_field_identity():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("update_struct_field", {"name": "a", "new_name": "b"}))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("delete_struct_field", {"name": "a"}))


def test_disassemble_range_passes_parameters_and_is_read_only(fake_backend):
    page = {"items": [], "offset": 0, "limit": 500, "total": 0, "has_more": False}
    fake_backend.ok("/disassemble_range", page)
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    assert call(mcp, "disassemble_range", start="0x1000", end="0x1010") == page
    assert call(mcp, "disassemble_range", start="0x1000", length=16, offset=2, limit=7) == page
    assert fake_backend.requests == [
        ("GET", "/disassemble_range", {"start": "0x1000", "end": "0x1010", "offset": "0", "limit": "500"}),
        ("GET", "/disassemble_range", {"start": "0x1000", "length": "16", "offset": "2", "limit": "7"}),
    ]


@pytest.mark.parametrize("args", [{}, {"end": "0x1010", "length": 16}])
def test_disassemble_range_requires_exactly_one_of_end_and_length(fake_backend, args):
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="INVALID_PARAMETER"):
        asyncio.run(mcp.call_tool("disassemble_range", {"start": "0x1000", **args}))
    assert fake_backend.requests == []


def test_create_function_passes_parameters(fake_backend):
    created = {"function": {"name": "fresh", "address": "00401000"}, "instructions_created": 3}
    fake_backend.ok("/create_function", created)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "create_function", address="0x401000") == created
    assert fake_backend.requests[-1] == ("POST", "/create_function",
                                         {"address": "0x401000", "disassemble": "True"})
    call(mcp, "create_function", address="0x401000", name="fresh", disassemble=False)
    assert fake_backend.requests[-1] == ("POST", "/create_function", {
        "address": "0x401000", "name": "fresh", "disassemble": "False"})


def test_create_function_is_refused_in_read_only_mode(fake_backend):
    fake_backend.ok("/create_function", {})
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    with pytest.raises(ToolError, match="Unknown tool"):
        asyncio.run(mcp.call_tool("create_function", {"address": "0x401000"}))
    assert fake_backend.requests == []


def test_create_function_error_is_a_tool_error(fake_backend):
    fake_backend.fail("/create_function", 409, "NAME_CONFLICT", "A function already exists at 00401000")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="NAME_CONFLICT"):
        asyncio.run(mcp.call_tool("create_function", {"address": "0x401000"}))
