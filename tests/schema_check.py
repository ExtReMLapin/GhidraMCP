"""Validates real tool answers against the outputSchema the server publishes for the tool."""

import asyncio

import jsonschema

# Every tool whose answer was validated in this test session (see test_output_schemas.py).
VALIDATED: set[str] = set()

_schemas: dict[int, dict[str, dict]] = {}


def output_schemas(mcp) -> dict[str, dict]:
    key = id(mcp)
    if key not in _schemas:
        _schemas[key] = {t.name: t.outputSchema for t in asyncio.run(mcp.list_tools())}
    return _schemas[key]


def check_output(mcp, tool: str, structured) -> None:
    """Raises jsonschema.ValidationError if `structured` does not match the tool's outputSchema."""
    schema = output_schemas(mcp)[tool]
    assert schema is not None, f"{tool} has no outputSchema"
    jsonschema.validate(instance=structured, schema=schema)
    VALIDATED.add(tool)


def call_checked(mcp, tool: str, **args):
    """mcp.call_tool, with the structured answer validated against the tool's outputSchema.

    Returns the structured answer (or the parsed text when the tool has none)."""
    result = asyncio.run(mcp.call_tool(tool, args))
    assert isinstance(result, tuple), f"{tool} returned no structured content"
    structured = result[1]
    check_output(mcp, tool, structured)
    return structured
