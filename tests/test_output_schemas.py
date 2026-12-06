"""Every tool publishes a real outputSchema (see ghidra_mcp/schemas.py)."""

import asyncio
import json
from types import SimpleNamespace

import jsonschema
import pytest

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.schemas import OUTPUT_SHAPES, OWN_SCHEMA_TOOLS, output_schema
from ghidra_mcp.server import create_server

GENERIC = {"type": "object", "additionalProperties": True}


class _Session:
    dynamic = True
    open_roots: list = []


@pytest.fixture(scope="module")
def tools():
    backend = SimpleNamespace(status="ready", wait_ready=lambda timeout: True)
    mcp = create_server(backend, capabilities=None, headless=_Session())
    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def walk(node):
    """Every dict of a schema, depth first."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def test_there_is_a_shape_for_every_tool_and_no_shape_for_a_missing_one(tools):
    assert set(tools) - set(OUTPUT_SHAPES) == OWN_SCHEMA_TOOLS
    assert set(OUTPUT_SHAPES) - set(tools) == set()


def test_no_tool_keeps_the_generic_object_schema(tools):
    for name, tool in tools.items():
        assert tool.outputSchema is not None, name
        assert tool.outputSchema != GENERIC, name
        assert tool.outputSchema.get("properties"), name


def test_each_tool_publishes_the_schema_of_its_shape(tools):
    for name, shape in OUTPUT_SHAPES.items():
        assert tools[name].outputSchema == output_schema(shape), name


def test_schemas_are_self_contained_and_never_close_the_object(tools):
    for name, tool in tools.items():
        for node in walk(tool.outputSchema):
            assert "$ref" not in node and "$defs" not in node, name
            # A newer backend may add fields: unknown properties must stay valid.
            assert node.get("additionalProperties") is not False, name


def test_schemas_are_valid_json_schema_and_json_serializable(tools):
    for name, tool in tools.items():
        jsonschema.Draft202012Validator.check_schema(tool.outputSchema)
        json.dumps(tool.outputSchema)


PAGE_TOOLS = [
    "list_functions", "search_functions_by_name", "list_classes", "list_namespaces", "list_segments",
    "list_imports", "list_exports", "list_data_items", "list_strings", "list_symbols",
    "list_data_types", "list_data_type_categories", "disassemble_function", "disassemble_range",
    "get_xrefs_to", "get_xrefs_from", "get_function_xrefs", "search_bytes",
]


@pytest.mark.parametrize("name", PAGE_TOOLS)
def test_listing_tools_share_the_page_shape(tools, name):
    schema = tools[name].outputSchema
    assert {"items", "offset", "limit", "total", "has_more"} <= set(schema["required"])
    assert schema["properties"]["items"]["type"] == "array"
    assert schema["properties"]["has_more"]["type"] == "boolean"
    assert schema["properties"]["items"]["items"], name


def test_list_items_describe_their_own_fields(tools):
    item = tools["list_functions"].outputSchema["properties"]["items"]["items"]
    assert set(item["required"]) == {"name", "address"}
    xref = tools["get_xrefs_to"].outputSchema["properties"]["items"]["items"]
    assert "from" in xref["properties"] and "from_function" in xref["properties"]
    assert "truncated" in tools["search_bytes"].outputSchema["required"]


def nullable(schema):
    return {"type": "null"} in schema.get("anyOf", [])


def test_nullable_fields_are_declared_nullable(tools):
    comments = tools["get_comments"].outputSchema
    assert set(comments["required"]) == {"address", "pre", "post", "eol", "plate", "repeatable"}
    assert not nullable(comments["properties"]["address"])
    for kind in ("pre", "post", "eol", "plate", "repeatable"):
        assert nullable(comments["properties"][kind]), kind
    calls = tools["get_function_calls"].outputSchema["properties"]
    assert nullable(calls["callers"]) and nullable(calls["callees"])
    status = tools["ghidra_status"].outputSchema["properties"]
    assert nullable(status["error"]) and nullable(status["binary"])


def test_optional_fields_are_not_required(tools):
    status = tools["ghidra_status"].outputSchema
    assert "hint" in status["properties"] and "hint" not in status["required"]
    progress = next(o for o in status["properties"]["progress"]["anyOf"] if o.get("type") == "object")
    assert {"phase", "step", "steps", "message", "current", "maximum", "percent", "analyzer",
            "analyzers_started", "analyzers_enabled", "address"} <= set(progress["properties"])


def test_list_methods_keeps_its_wrapped_list_schema(tools):
    schema = tools["list_methods"].outputSchema
    assert schema["properties"]["result"]["type"] == "array"


def validates(tools, name, payload):
    jsonschema.validate(payload, tools[name].outputSchema)


def test_a_backend_answer_with_an_extra_field_still_validates(tools):
    page = {"items": [{"name": "main", "address": "00401000", "new_field": 1}], "offset": 0,
            "limit": 100, "total": 1, "has_more": False, "added_later": True}
    validates(tools, "list_functions", page)


def test_a_wrong_shape_does_not_validate(tools):
    for bad in ({}, {"items": [], "offset": 0, "limit": 1, "total": 0},  # has_more missing
                {"items": [{"name": "main"}], "offset": 0, "limit": 1, "total": 1, "has_more": False},
                {"items": [], "offset": "0", "limit": 1, "total": 0, "has_more": False}):
        with pytest.raises(jsonschema.ValidationError):
            validates(tools, "list_functions", bad)


def test_the_published_schema_validates_what_a_fake_backend_sends(fake_backend):
    """Through a real FastMCP server and the low-level output validation of the SDK."""
    from mcp.shared.memory import create_connected_server_and_client_session

    fake_backend.ok("/comments", {"address": "00401000", "pre": None, "post": None, "eol": "x",
                                   "plate": None, "repeatable": None})
    mcp = create_server(GhidraBackend(fake_backend.url), capabilities=set())

    async def run():
        async with create_connected_server_and_client_session(mcp) as client:
            return await client.call_tool("get_comments", {"address": "0x401000"})

    result = asyncio.run(run())
    assert not result.isError, result.content
    assert result.structuredContent["eol"] == "x"
    assert result.structuredContent["pre"] is None  # not rewritten by a model
    fake_backend.ok("/comments", {"address": "00401000", "pre": 5})
    result = asyncio.run(run())
    assert result.isError and "validation" in result.content[0].text.lower()
