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
# Reverse-engineering tools added on top of the data type and byte tools.
RE_WRITE_TOOLS = {
    "disassemble_at", "set_register_value", "set_comment", "create_label", "delete_label",
    "set_function_attributes", "add_reference", "remove_reference",
}
RE_READ_TOOLS = {
    "get_comments", "list_symbols", "get_call_graph", "get_function_variables",
    "list_jump_tables",
}
# Second batch (see test_tools_re2.py); only the write tools matter to the read-only policy here.
RE2_WRITE_TOOLS = {
    "undo", "redo", "create_memory_block", "set_block_permissions", "set_image_base",
    "set_bookmark", "delete_bookmark", "set_equate", "clear_equate", "assemble_at", "reanalyze",
}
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
    assert writable - readonly == (
        {name for name, _ in WRITE_CALLS} | DATA_TYPE_WRITE_TOOLS | CODE_WRITE_TOOLS | RE_WRITE_TOOLS |
        RE2_WRITE_TOOLS
    )
    assert DATA_TYPE_READ_TOOLS <= readonly
    assert RE_READ_TOOLS <= readonly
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


# ---- Reverse-engineering tools --------------------------------------------------------------


def test_create_function_forwards_mode_only_when_given(fake_backend):
    fake_backend.ok("/create_function", {"function": {}, "instructions_created": 1})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "create_function", address="0x1001", mode="thumb")
    assert fake_backend.requests[-1] == ("POST", "/create_function", {
        "address": "0x1001", "disassemble": "True", "mode": "thumb"})
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("create_function", {"address": "0x1001", "mode": "mips"}))
    assert len(fake_backend.requests) == 1


def test_disassemble_at_forwards_parameters(fake_backend):
    result = {"address": "00001000", "mode": "thumb", "mode_applied": True, "note": None,
              "instructions_created": 2, "instructions": [], "truncated": False}
    fake_backend.ok("/disassemble_at", result)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "disassemble_at", address="0x1001", mode="thumb", length=8) == result
    assert fake_backend.requests[-1] == ("POST", "/disassemble_at", {
        "address": "0x1001", "mode": "thumb", "length": "8"})
    call(mcp, "disassemble_at", address="0x1000")
    assert fake_backend.requests[-1] == ("POST", "/disassemble_at", {
        "address": "0x1000", "mode": "auto"})


@pytest.mark.parametrize("args", [{"mode": "mips"}, {"length": 0}, {"length": -4}])
def test_disassemble_at_rejects_bad_arguments_before_backend(fake_backend, args):
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("disassemble_at", {"address": "0x1000", **args}))
    assert fake_backend.requests == []


def test_set_register_value_forwards_parameters(fake_backend):
    fake_backend.ok("/set_register_value", {"register": "TMode", "value": "0x1"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "set_register_value", register="TMode", start="0x0", end="0xff",
                value="1") == {"register": "TMode", "value": "0x1"}
    assert fake_backend.requests == [("POST", "/set_register_value", {
        "register": "TMode", "start": "0x0", "end": "0xff", "value": "1"})]


def test_comment_tools_forward_parameters(fake_backend):
    comments = {"address": "00401000", "pre": None, "post": None, "eol": "x", "plate": None,
                "repeatable": None}
    fake_backend.ok("/comments", comments)
    fake_backend.ok("/set_comment", {"address": "00401000", "comment_type": "PLATE", "comment": "hi"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "get_comments", address="0x401000") == comments
    call(mcp, "set_comment", address="0x401000", type="plate", text="hi")
    call(mcp, "set_comment", address="0x401000", type="eol", text="")
    assert fake_backend.requests[:2] == [
        ("GET", "/comments", {"address": "0x401000"}),
        ("POST", "/set_comment", {"address": "0x401000", "type": "plate", "text": "hi"}),
    ]
    # An empty text (clears the comment) is sent; the fake server's form parser drops empty values.
    method, path, params = fake_backend.requests[2]
    assert (method, path) == ("POST", "/set_comment")
    assert params["address"] == "0x401000" and params["type"] == "eol"
    assert params.get("text", "") == ""


def test_set_comment_rejects_unknown_type_before_backend(fake_backend):
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("set_comment", {"address": "0x1", "type": "header", "text": "x"}))
    assert fake_backend.requests == []


def test_list_symbols_forwards_parameters_and_defaults(fake_backend):
    page = {"items": [], "offset": 0, "limit": 100, "total": 0, "has_more": False}
    fake_backend.ok("/symbols", page)
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    assert call(mcp, "list_symbols") == page
    call(mcp, "list_symbols", namespace="A::B", filter="x", offset=3, limit=7)
    assert fake_backend.requests == [
        ("GET", "/symbols", {"offset": "0", "limit": "100"}),
        ("GET", "/symbols", {"namespace": "A::B", "filter": "x", "offset": "3", "limit": "7"}),
    ]


def test_label_tools_forward_parameters(fake_backend):
    fake_backend.ok("/create_label", {"symbol": {}, "namespace_created": False})
    fake_backend.ok("/delete_label", {"address": "00401000", "name": "x", "namespace": "Global"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "create_label", address="0x401000", name="x")
    call(mcp, "create_label", address="0x401000", name="y", namespace="A::B")
    call(mcp, "delete_label", address="0x401000", name="x")
    assert fake_backend.requests == [
        ("POST", "/create_label", {"address": "0x401000", "name": "x"}),
        ("POST", "/create_label", {"address": "0x401000", "name": "y", "namespace": "A::B"}),
        ("POST", "/delete_label", {"address": "0x401000", "name": "x"}),
    ]


def test_create_label_conflict_is_a_tool_error(fake_backend):
    fake_backend.fail("/create_label", 409, "NAME_CONFLICT", "A label named 'x' already exists")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="NAME_CONFLICT"):
        asyncio.run(mcp.call_tool("create_label", {"address": "0x1", "name": "x"}))


def test_set_function_attributes_sends_tags_as_json_and_skips_unset(fake_backend):
    fake_backend.ok("/set_function_attributes", {"changes": []})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "set_function_attributes", address="0x401000", no_return=True,
         calling_convention="__stdcall", tags_add=["crypto", "hot"], tags_remove=["old"])
    method, path, params = fake_backend.requests[-1]
    assert (method, path) == ("POST", "/set_function_attributes")
    assert params["no_return"] == "True" and params["calling_convention"] == "__stdcall"
    assert json.loads(params["tags_add"]) == ["crypto", "hot"]
    assert json.loads(params["tags_remove"]) == ["old"]
    assert "inline" not in params
    call(mcp, "set_function_attributes", address="0x401000", inline=False)
    assert fake_backend.requests[-1][2] == {"address": "0x401000", "inline": "False"}


def test_reference_tools_forward_parameters(fake_backend):
    fake_backend.ok("/add_reference", {"reference": {}, "created": True})
    fake_backend.ok("/remove_reference", {"from": "1"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "add_reference", from_address="0x401000", to_address="0x402000", ref_type="DATA")
    call(mcp, "add_reference", from_address="0x401000", to_address="0x402000",
         ref_type="READ", operand_index=1)
    call(mcp, "remove_reference", from_address="0x401000", to_address="0x402000", operand_index=-1)
    assert fake_backend.requests == [
        ("POST", "/add_reference", {"from_address": "0x401000", "to_address": "0x402000",
                                    "ref_type": "DATA", "operand_index": "0"}),
        ("POST", "/add_reference", {"from_address": "0x401000", "to_address": "0x402000",
                                    "ref_type": "READ", "operand_index": "1"}),
        ("POST", "/remove_reference", {"from_address": "0x401000", "to_address": "0x402000",
                                       "operand_index": "-1"}),
    ]


def test_get_call_graph_forwards_parameters_and_is_read_only(fake_backend):
    graph = {"nodes": [], "edges": [], "truncated": False}
    fake_backend.ok("/call_graph", graph)
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    assert call(mcp, "get_call_graph", address="0x401000") == graph
    call(mcp, "get_call_graph", address="0x401000", direction="callers", depth=5, max_nodes=20)
    assert fake_backend.requests == [
        ("GET", "/call_graph", {"address": "0x401000", "direction": "callees", "depth": "2",
                                "max_nodes": "200"}),
        ("GET", "/call_graph", {"address": "0x401000", "direction": "callers", "depth": "5",
                                "max_nodes": "20"}),
    ]
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("get_call_graph", {"address": "0x1", "direction": "both"}))
    assert len(fake_backend.requests) == 2


def test_call_graph_depth_error_comes_from_the_backend(fake_backend):
    fake_backend.fail("/call_graph", 400, "INVALID_PARAMETER", "depth must be between 1 and 10")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="depth must be"):
        asyncio.run(mcp.call_tool("get_call_graph", {"address": "0x1", "depth": 99}))


def test_variable_and_jump_table_tools_forward_address(fake_backend):
    fake_backend.ok("/function_variables", {"variables": []})
    fake_backend.ok("/jump_tables", {"tables": []})
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    assert call(mcp, "get_function_variables", address="0x401000") == {"variables": []}
    assert call(mcp, "list_jump_tables", address="0x401000") == {"tables": []}
    assert fake_backend.requests == [
        ("GET", "/function_variables", {"address": "0x401000"}),
        ("GET", "/jump_tables", {"address": "0x401000"}),
    ]


@pytest.mark.parametrize("tool,args", [
    ("disassemble_at", {"address": "0x1"}),
    ("set_register_value", {"register": "TMode", "start": "0x0", "end": "0x1", "value": "1"}),
    ("set_comment", {"address": "0x1", "type": "pre", "text": "x"}),
    ("create_label", {"address": "0x1", "name": "x"}),
    ("delete_label", {"address": "0x1", "name": "x"}),
    ("set_function_attributes", {"address": "0x1", "no_return": True}),
    ("add_reference", {"from_address": "0x1", "to_address": "0x2", "ref_type": "DATA"}),
    ("remove_reference", {"from_address": "0x1", "to_address": "0x2"}),
])
def test_new_write_tools_are_refused_in_read_only_mode(fake_backend, tool, args):
    mcp = create_server(GhidraBackend(fake_backend.url), read_only=True)
    with pytest.raises(ToolError, match="Unknown tool"):
        asyncio.run(mcp.call_tool(tool, args))
    assert fake_backend.requests == []
