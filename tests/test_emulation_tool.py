"""emulate_function: registration, annotations and parameter handling (no Ghidra needed)."""

import asyncio
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import LARGE_OUTPUT_TOOLS, MAX_RESULT_SIZE_CHARS, create_server

RESULT = {"stop_reason": "returned", "steps": 3, "final_pc": "00100000", "returned": True,
          "registers": {}, "memory": [], "notes": []}


def tools(mcp) -> dict:
    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


def server(fake_backend):
    fake_backend.ok("/emulate_function", RESULT)
    return create_server(GhidraBackend(fake_backend.url))


def test_emulate_function_is_a_documented_read_tool_that_survives_read_only():
    for read_only in (False, True):
        listed = tools(create_server(GhidraBackend(), capabilities=set(), read_only=read_only))
        tool = listed["emulate_function"]
        assert tool.title == "Emulate function"
        assert tool.annotations.readOnlyHint is True
        assert tool.annotations.openWorldHint is False
        assert len(tool.description) > 500
        assert "NOT modified" in tool.description
        assert tool.meta["anthropic/maxResultSizeChars"] == MAX_RESULT_SIZE_CHARS
    assert "emulate_function" in LARGE_OUTPUT_TOOLS


def test_emulate_function_sends_only_what_was_given(fake_backend):
    mcp = server(fake_backend)
    assert call(mcp, "emulate_function", address="0x1000") == RESULT
    method, path, params = fake_backend.requests[-1]
    assert (method, path) == ("POST", "/emulate_function")
    assert params == {"address": "0x1000", "mode": "auto", "stack_size": str(0x10000),
                      "max_steps": "100000", "trace": "False", "skip_calls": "False",
                      "timeout_seconds": "30"}


def test_emulate_function_encodes_structured_parameters_as_json(fake_backend):
    mcp = server(fake_backend)
    call(mcp, "emulate_function", address="0x1000", mode="thumb",
         registers={"r0": 4660, "r1": "0x20000000", "r2": -1},
         memory=[{"address": "0x20000000", "bytes": "de ad be ef"}],
         read_memory=[{"address": "0x20000000", "length": 4}], read_registers=["r0", "pc"],
         stop_at=["0x1010"], end="0x1020", trace=True, skip_calls=True, call_return_value=7,
         max_steps=500, stack_size=4096, timeout_seconds=5)
    params = fake_backend.requests[-1][2]
    assert json.loads(params["registers"]) == {"r0": "4660", "r1": "0x20000000", "r2": "-1"}
    assert json.loads(params["memory"]) == [{"address": "0x20000000", "bytes": "de ad be ef"}]
    assert json.loads(params["read_memory"]) == [{"address": "0x20000000", "length": 4}]
    assert json.loads(params["read_registers"]) == ["r0", "pc"]
    assert json.loads(params["stop_at"]) == ["0x1010"]
    assert params["end"] == "0x1020" and params["mode"] == "thumb"
    assert params["trace"] == "True" and params["skip_calls"] == "True"
    assert params["call_return_value"] == "7"
    assert (params["max_steps"], params["stack_size"], params["timeout_seconds"]) == (
        "500", "4096", "5")


BAD_ARGUMENTS = [
    {"max_steps": 0},
    {"max_steps": 5_000_001},
    {"stack_size": 255},
    {"stack_size": (1 << 20) + 1},
    {"timeout_seconds": 0},
    {"timeout_seconds": 61},
    {"registers": {"r0": True}},
    {"registers": {f"r{i}": "1" for i in range(65)}},
    {"memory": [{"address": "0x1", "bytes": "zz"}]},
    {"memory": [{"address": "0x1", "bytes": "a"}]},
    {"memory": [{"address": "0x1", "bytes": "00"}] * 65},
    {"memory": [{"address": "0x1", "bytes": "00" * (600 * 1024)}] * 2},
    {"read_memory": [{"address": "0x1", "length": 0}]},
    {"read_memory": [{"address": "0x1", "length": 65537}]},
    {"read_memory": [{"address": "0x1", "length": 65536}] * 3},
    {"read_memory": [{"address": "0x1", "length": 1}] * 17},
    {"read_registers": ["r0"] * 129},
    {"stop_at": ["0x1"] * 17},
    {"call_return_value": True},
    {"mode": "sideways"},
]


@pytest.mark.parametrize("args", BAD_ARGUMENTS, ids=lambda a: next(iter(a)))
def test_emulate_function_rejects_bad_arguments_before_the_backend(fake_backend, args):
    mcp = server(fake_backend)
    with pytest.raises((ToolError, ValueError), match="INVALID_PARAMETER|validation|mode"):
        asyncio.run(mcp.call_tool("emulate_function", {"address": "0x1000", **args}))
    assert fake_backend.requests == []


def test_emulate_function_requires_an_address(fake_backend):
    mcp = server(fake_backend)
    with pytest.raises(Exception, match="address"):
        asyncio.run(mcp.call_tool("emulate_function", {}))
    assert fake_backend.requests == []


def test_emulate_function_passes_backend_errors_on(fake_backend):
    fake_backend.fail("/emulate_function", 400, "INVALID_PARAMETER", "Unknown register 'zz'")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match=r"\[INVALID_PARAMETER\] Unknown register"):
        asyncio.run(mcp.call_tool("emulate_function", {"address": "0x1000"}))
