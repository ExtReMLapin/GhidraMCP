"""End-to-end tests of the reverse-engineering tools against a real headless Ghidra.

Skipped unless GHIDRA_INSTALL_DIR is set (same rules as test_headless_integration.py). Besides the
x86-64 sample binaries, tiny raw blobs are built here and imported without auto-analysis: an ARM
one (ARM/Thumb tests), an x86-64 one with recursion and one with a switch statement.
"""

import asyncio
import os
import struct
from pathlib import Path

import pytest
import requests
from mcp.server.fastmcp.exceptions import ToolError

# Fixtures and helpers shared with the main integration tests (not the tests themselves).
from test_headless_integration import (  # noqa: F401
    BINARIES,
    FIXTURES,
    GHIDRA,
    JAR,
    RAW_CODE,
    call,
    functions,
    headless,
    hex_addr,
    raw_base,
    raw_code,
    tool_error,
)

pytestmark = [
    pytest.mark.ghidra,
    pytest.mark.skipif(not GHIDRA, reason="GHIDRA_INSTALL_DIR not set"),
    pytest.mark.skipif(not JAR.is_file(), reason=f"extension jar not built: {JAR}"),
]


def raw_session(tmp_path_factory, name: str, blob: bytes, language: str):
    pytest.importorskip("pyghidra")
    from ghidra_mcp.backend import DeferredBackend
    from ghidra_mcp.headless import HeadlessOptions, HeadlessSession
    from ghidra_mcp.server import create_server

    path = tmp_path_factory.mktemp(name) / f"{name}.bin"
    path.write_bytes(blob)
    backend = DeferredBackend(5, 120, wait_timeout=1)
    session = HeadlessSession(
        HeadlessOptions(binary=path, ghidra_install_dir=Path(GHIDRA), extension_jar=JAR,
                        analyze=False, language=language),
        backend,
    )
    session.start()
    session.load()
    return session, backend, create_server(backend, capabilities=set())


def http(backend, method: str, endpoint: str, **params) -> dict:
    """A raw backend request, to see the error codes the Java side answers whatever Python allows."""
    with requests.Session() as s:
        s.trust_env = False
        if method == "GET":
            return s.get(backend.base_url + endpoint, params=params).json()
        return s.post(backend.base_url + endpoint, data=params).json()


def read_hex(mcp, address: str, length: int) -> str:
    return call(mcp, "get_bytes", address=address, length=length)["bytes"]


# ---- ARM / Thumb --------------------------------------------------------------------------------

ARM_BLOB = bytearray(0x80)
ARM_BLOB[0x00:0x08] = bytes.fromhex("0100a0e3" "1eff2fe1")        # mov r0,#1 ; bx lr   (ARM)
ARM_BLOB[0x10:0x16] = bytes.fromhex("0120" "0230" "7047")          # movs r0,#1; adds r0,#2; bx lr
ARM_BLOB[0x20:0x26] = bytes.fromhex("80b5" "0320" "80bd")          # push {r7,lr}; movs r0,#3; pop {r7,pc}
ARM_BLOB[0x40:0x48] = bytes.fromhex("0120" "0221" "0322" "7047")   # movs r0,#1; movs r1,#2; movs r2,#3; bx lr
ARM_BLOB[0x50:0x56] = bytes.fromhex("0520" "0621" "7047")          # movs r0,#5; movs r1,#6; bx lr
ARM_BLOB[0x60:0x64] = bytes.fromhex("0720" "7047")                 # movs r0,#7; bx lr
ARM_BLOB = bytes(ARM_BLOB)


@pytest.fixture(scope="module")
def arm(tmp_path_factory):
    session, backend, mcp = raw_session(tmp_path_factory, "armblob", ARM_BLOB, "ARM:LE:32:v7")
    try:
        yield backend, mcp
    finally:
        session.close()


def arm_base(mcp) -> int:
    blocks = call(mcp, "list_segments")["items"]
    assert len(blocks) == 1 and blocks[0]["size"] == len(ARM_BLOB)
    return int(blocks[0]["start"], 16)


def listing(mcp, base: int, offset: int, length: int) -> list[dict]:
    return call(mcp, "disassemble_range", start=hex_addr(base + offset), length=length, limit=200)["items"]


def test_arm_blob_starts_without_code(arm):
    _, mcp = arm
    assert call(mcp, "get_program_info")["language_id"] == "ARM:LE:32:v7"
    base = arm_base(mcp)
    assert {line["kind"] for line in listing(mcp, base, 0, 0x80)} == {"undefined"}


def test_disassemble_at_arm_mode(arm):
    _, mcp = arm
    base = arm_base(mcp)
    result = call(mcp, "disassemble_at", address=hex_addr(base), mode="arm")
    assert result["mode"] == "arm" and result["mode_applied"] is True and result["note"] is None
    assert int(result["address"], 16) == base
    assert result["instructions_created"] == 2 and not result["truncated"]
    assert [i["bytes"] for i in result["instructions"]] == ["0100a0e3", "1eff2fe1"]
    assert result["instructions"][0]["instruction"].startswith("mov r0,#0x1")
    assert result["instructions"][1]["instruction"].startswith("bx lr")
    kinds = [line["kind"] for line in listing(mcp, base, 0, 0x10)]
    assert kinds[:2] == ["instruction", "instruction"]
    # Disassembling does not create a function.
    assert call(mcp, "list_functions")["total"] == 0


def test_disassemble_at_thumb_mode_and_odd_address(arm):
    _, mcp = arm
    base = arm_base(mcp)
    result = call(mcp, "disassemble_at", address=hex_addr(base + 0x10), mode="thumb")
    assert result["mode_applied"] is True and result["instructions_created"] == 3
    assert [i["bytes"] for i in result["instructions"]] == ["0120", "0230", "7047"]
    assert [i["instruction"].split()[0] for i in result["instructions"]] == ["movs", "adds", "bx"]
    # An address with bit 0 set (interworking pointer) on code that is already Thumb: no change.
    again = call(mcp, "disassemble_at", address=hex_addr(base + 0x11), mode="auto")
    assert int(again["address"], 16) == base + 0x10
    assert again["instructions_created"] == 0 and "Thumb" in again["note"]
    assert call(mcp, "disassemble_at", address=hex_addr(base + 0x10), mode="thumb")[
        "instructions_created"] == 0


def test_disassemble_at_thumb_with_odd_address_removes_bit0(arm):
    _, mcp = arm
    base = arm_base(mcp)
    result = call(mcp, "disassemble_at", address=hex_addr(base + 0x21), mode="thumb")
    assert int(result["address"], 16) == base + 0x20 and "Bit 0" in result["note"]
    assert result["instructions_created"] == 3
    assert [i["bytes"] for i in result["instructions"]] == ["80b5", "0320", "80bd"]


def test_disassemble_at_arm_mode_error_cases(arm):
    backend, mcp = arm
    base = arm_base(mcp)
    # ARM code was decoded at base: asking for Thumb there is a conflict and changes nothing.
    before = listing(mcp, base, 0, 8)
    tool_error(mcp, "disassemble_at", "CONFLICT", address=hex_addr(base), mode="thumb")
    assert listing(mcp, base, 0, 8) == before
    # The reverse: Thumb code asked as ARM.
    tool_error(mcp, "disassemble_at", "CONFLICT", address=hex_addr(base + 0x10), mode="arm")
    # An odd address cannot be ARM.
    tool_error(mcp, "disassemble_at", "INVALID_PARAMETER", address=hex_addr(base + 0x31), mode="arm")
    assert http(backend, "POST", "disassemble_at", address=hex_addr(base + 0x30),
                mode="mips")["error"]["code"] == "INVALID_PARAMETER"


def test_disassemble_at_length_limits_the_range(arm):
    _, mcp = arm
    base = arm_base(mcp)
    result = call(mcp, "disassemble_at", address=hex_addr(base + 0x40), mode="thumb", length=4)
    assert result["instructions_created"] == 2
    assert [i["bytes"] for i in result["instructions"]] == ["0120", "0221"]
    kinds = {int(line["address"], 16) - base: line["kind"] for line in listing(mcp, base, 0x40, 8)}
    assert kinds[0x40] == kinds[0x42] == "instruction" and kinds[0x44] == "undefined"
    # Without length the control flow is followed through the rest.
    rest = call(mcp, "disassemble_at", address=hex_addr(base + 0x44), mode="thumb")
    assert rest["instructions_created"] == 2


def test_set_register_value_drives_auto_mode(arm):
    backend, mcp = arm
    base = arm_base(mcp)
    start, end = hex_addr(base + 0x50), hex_addr(base + 0x5f)
    done = call(mcp, "set_register_value", register="TMode", start=start, end=end, value="1")
    assert done["register"] == "TMode" and done["value"] == "0x1"
    assert done["previous_value"] in (None, "0x0")
    # `auto` keeps the context: the region is now decoded as Thumb without any mode argument.
    result = call(mcp, "disassemble_at", address=start, mode="auto")
    assert result["instructions_created"] == 3
    assert [i["bytes"] for i in result["instructions"]] == ["0520", "0621", "7047"]
    # Changing the context under instructions that are already decoded is refused, unchanged.
    tool_error(mcp, "set_register_value", "conflicts with one or more instructions", register="TMode",
               start=start, end=end, value="0x0")
    # Over undecoded bytes it can be changed again (hex value); the previous value is reported.
    free_start, free_end = hex_addr(base + 0x70), hex_addr(base + 0x7f)
    call(mcp, "set_register_value", register="TMode", start=free_start, end=free_end, value="1")
    again = call(mcp, "set_register_value", register="TMode", start=free_start, end=free_end,
                 value="0x0")
    assert again["value"] == "0x0" and again["previous_value"] == "0x1"


def test_set_register_value_errors(arm):
    backend, mcp = arm
    base = arm_base(mcp)
    start, end = hex_addr(base), hex_addr(base + 7)
    tool_error(mcp, "set_register_value", "NOT_FOUND", register="NoSuchReg", start=start, end=end, value="1")
    tool_error(mcp, "set_register_value", "INVALID_PARAMETER", register="TMode", start=start, end=end, value="2")
    tool_error(mcp, "set_register_value", "INVALID_PARAMETER", register="TMode", start=start, end=end, value="abc")
    tool_error(mcp, "set_register_value", "INVALID_PARAMETER", register="TMode", start=end, end=start, value="1")
    tool_error(mcp, "set_register_value", "BAD_ADDRESS", register="TMode", start="zz", end=end, value="1")
    tool_error(mcp, "set_register_value", "NOT_FOUND", register="TMode", start=start,
               end=hex_addr(base + 0x10000), value="1")
    assert http(backend, "POST", "set_register_value", register="TMode", start=start, end=end)[
        "error"]["code"] == "MISSING_PARAMETER"


def test_create_function_with_thumb_mode(arm):
    backend, mcp = arm
    base = arm_base(mcp)
    # An odd entry address (interworking pointer) on bytes that are not code yet.
    created = call(mcp, "create_function", address=hex_addr(base + 0x61), mode="thumb", name="thumb_fn")
    fn = created["function"]
    assert created["instructions_created"] == 2
    assert fn["name"] == "thumb_fn" and int(fn["address"], 16) == base + 0x60
    assert fn["body_size"] == 4
    lines = call(mcp, "disassemble_function", address=fn["address"])["items"]
    assert [line["bytes"] for line in lines] == ["0720", "7047"]
    # On code that was already decoded (here by disassemble_at) the mode changes nothing.
    existing = call(mcp, "create_function", address=hex_addr(base + 0x21), mode="auto", name="push_fn")
    assert existing["instructions_created"] == 0
    assert int(existing["function"]["address"], 16) == base + 0x20
    assert existing["function"]["body_size"] == 6
    # Without a mode the old behavior stays: the bytes are decoded as ARM (the default context).
    arm_fn = call(mcp, "create_function", address=hex_addr(base + 0x70), name="default_mode_fn")
    assert arm_fn["instructions_created"] >= 1
    # create_function with an unknown mode is refused by the schema, and by the backend.
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("create_function", {"address": hex_addr(base + 0x40), "mode": "mips"}))
    assert http(backend, "POST", "create_function", address=hex_addr(base + 0x40),
                mode="mips")["error"]["code"] == "INVALID_PARAMETER"


# ---- x86: the mode is ignored --------------------------------------------------------------------


def test_disassemble_at_on_x86_ignores_the_mode(raw_code):
    mcp = raw_code
    base = raw_base(mcp)
    result = call(mcp, "disassemble_at", address=hex_addr(base), mode="thumb")
    assert result["mode_applied"] is False and "no TMode register" in result["note"]
    assert result["instructions_created"] == 5
    assert [i["bytes"] for i in result["instructions"]] == ["55", "4889e5", "90", "5d", "c3"]
    # Same thing again: nothing to do, whatever the mode.
    for mode in ("auto", "arm", "thumb"):
        again = call(mcp, "disassemble_at", address=hex_addr(base), mode=mode)
        assert again["instructions_created"] == 0 and again["mode_applied"] is False


def test_disassemble_at_on_x86_auto_has_no_note_and_default_is_auto(raw_code):
    mcp = raw_code
    base = raw_base(mcp)
    result = call(mcp, "disassemble_at", address=hex_addr(base + 0x10))
    assert result["mode"] == "auto" and result["note"] is None and result["mode_applied"] is False
    assert result["instructions_created"] == 2
    assert [i["instruction"].split()[0] for i in result["instructions"]] == ["MOV", "RET"]


def test_disassemble_at_errors_roll_back(raw_code):
    mcp = raw_code
    base = raw_base(mcp)
    bad = hex_addr(base + 0x30)  # ff ff ff ff
    before = call(mcp, "disassemble_range", start=bad, length=16)
    tool_error(mcp, "disassemble_at", "DISASSEMBLY_FAILED", address=bad)
    assert call(mcp, "disassemble_range", start=bad, length=16) == before
    tool_error(mcp, "disassemble_at", "BAD_ADDRESS", address="not-an-address")
    tool_error(mcp, "disassemble_at", "NOT_FOUND", address="0x0100000")
    # base + 2 is in the middle of the 3-byte `mov rbp,rsp` decoded by the tests above.
    tool_error(mcp, "disassemble_at", "DISASSEMBLY_FAILED", address=hex_addr(base + 0x2))
    tool_error(mcp, "disassemble_at", "INVALID_PARAMETER", address=hex_addr(base + 0x20), length=0)
    tool_error(mcp, "disassemble_at", "INVALID_PARAMETER", address=hex_addr(base + 0x20), length=65537)
    with pytest.raises(ToolError):  # the tool schema rejects it
        asyncio.run(mcp.call_tool("disassemble_at", {"address": hex_addr(base + 0x20), "mode": "mips"}))


def test_create_function_with_mode_on_x86_behaves_as_before(raw_code):
    mcp = raw_code
    base = raw_base(mcp)
    created = call(mcp, "create_function", address=hex_addr(base + 0x20), name="caller_demo", mode="thumb")
    assert created["function"]["name"] == "caller_demo" and created["instructions_created"] == 2
    tool_error(mcp, "create_function", "NAME_CONFLICT", address=hex_addr(base + 0x20), mode="thumb")
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("create_function", {"address": hex_addr(base + 0x10), "mode": "mips"}))


# ---- Comments --------------------------------------------------------------------------------------

COMMENT_TYPES = ("pre", "post", "eol", "plate", "repeatable")


def test_comments_round_trip_for_every_type(headless):
    _, backend, mcp = headless
    entry = functions(mcp)["add_numbers"]
    empty = call(mcp, "get_comments", address=entry)
    assert set(empty) == {"address", "pre", "post", "eol", "plate", "repeatable"}
    assert empty["address"] == entry and empty["eol"] is None and empty["repeatable"] is None
    original = {k: empty[k] for k in COMMENT_TYPES}  # the importer may have left some comments
    for kind in COMMENT_TYPES:
        done = call(mcp, "set_comment", address=entry, type=kind, text=f"{kind} note")
        assert done == {"address": entry, "comment_type": kind.upper(), "comment": f"{kind} note"}
    full = call(mcp, "get_comments", address=entry)
    assert {k: full[k] for k in COMMENT_TYPES} == {k: f"{k} note" for k in COMMENT_TYPES}
    # The older tools are shortcuts for pre and eol.
    call(mcp, "set_decompiler_comment", address=entry, comment="via decompiler tool")
    assert call(mcp, "get_comments", address=entry)["pre"] == "via decompiler tool"
    assert call(mcp, "disassemble_function", address=entry)["items"][0]["comment"] == "eol note"
    # The case of the type does not matter to the backend; an empty text clears.
    cleared = call(mcp, "set_comment", address=entry, type="eol", text="")
    assert cleared["comment"] is None
    assert http(backend, "POST", "set_comment", address=entry, type="PLATE", text="")["success"] is True
    call(mcp, "set_comment", address=entry, type="plate", text=original["plate"] or "")
    for kind in COMMENT_TYPES:
        call(mcp, "set_comment", address=entry, type=kind, text=original[kind] or "")
    assert call(mcp, "get_comments", address=entry) == empty


def test_comment_errors(headless):
    _, backend, mcp = headless
    entry = functions(mcp)["add_numbers"]
    # Python rejects an unknown type from the tool schema; the backend answers a stable code.
    with pytest.raises(ToolError):
        asyncio.run(mcp.call_tool("set_comment", {"address": entry, "type": "header", "text": "x"}))
    reply = http(backend, "POST", "set_comment", address=entry, type="header", text="x")
    assert reply["error"]["code"] == "INVALID_PARAMETER" and "repeatable" in reply["error"]["message"]
    assert http(backend, "POST", "set_comment", address=entry, text="x")["error"]["code"] == "MISSING_PARAMETER"
    assert http(backend, "POST", "set_comment", address=entry, type="pre")["error"]["code"] == "MISSING_PARAMETER"
    tool_error(mcp, "set_comment", "BAD_ADDRESS", address="nope", type="pre", text="x")
    tool_error(mcp, "set_comment", "NOT_FOUND", address="0x0", type="pre", text="x")
    tool_error(mcp, "get_comments", "BAD_ADDRESS", address="nope")
    tool_error(mcp, "get_comments", "NOT_FOUND", address="0x0")
    assert call(mcp, "get_comments", address=entry)["pre"] != "x"


# ---- Symbols and labels ----------------------------------------------------------------------------


def symbols(mcp, **args) -> dict:
    return call(mcp, "list_symbols", limit=2000, **args)


def test_list_symbols_filter_namespace_and_pagination(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    found = symbols(mcp, filter="ADD_NUMBERS")
    functions_found = [s for s in found["items"] if s["type"] == "Function"]
    assert [s["name"] for s in functions_found] == ["add_numbers"]
    assert functions_found[0]["address"] == fns["add_numbers"]
    assert set(functions_found[0]) == {"name", "address", "namespace", "type", "source", "primary",
                                       "external"}
    assert functions_found[0]["namespace"] == "Global"
    # Not parameters or local variables; everything is in address order as far as it has one.
    everything = symbols(mcp)
    assert everything["total"] == len(everything["items"]) > 5
    assert {s["type"] for s in everything["items"]}.isdisjoint({"Parameter", "Local Variable"})
    g = symbols(mcp, namespace="Global")
    assert {s["namespace"] for s in g["items"]} == {"Global"}
    page = call(mcp, "list_symbols", limit=2, offset=1)
    assert len(page["items"]) == 2 and page["has_more"] and page["items"] == everything["items"][1:3]
    tool_error(mcp, "list_symbols", "NOT_FOUND", namespace="No::Such::Namespace")


def test_labels_create_list_and_delete(headless):
    _, backend, mcp = headless
    entry = functions(mcp)["mul_numbers"]
    made = call(mcp, "create_label", address=entry, name="mul_alias")
    assert made["namespace_created"] is False
    assert made["symbol"]["name"] == "mul_alias" and made["symbol"]["address"] == entry
    assert made["symbol"]["source"] == "USER_DEFINED" and made["symbol"]["type"] == "Label"
    assert made["symbol"]["primary"] is False  # the function's own name stays primary
    assert call(mcp, "get_function_by_address", address=entry)["name"] == "mul_numbers"
    assert [s["address"] for s in symbols(mcp, filter="mul_alias")["items"]] == [entry]

    tool_error(mcp, "create_label", "NAME_CONFLICT", address=entry, name="mul_alias")

    # The same name in a namespace (created on the fly) is another label.
    nested = call(mcp, "create_label", address=entry, name="mul_alias", namespace="Fixture::Sub")
    assert nested["namespace_created"] is True and nested["symbol"]["namespace"] == "Fixture::Sub"
    again = call(mcp, "create_label", address=entry, name="other", namespace="Fixture::Sub")
    assert again["namespace_created"] is False
    assert [s["name"] for s in symbols(mcp, namespace="Fixture::Sub")["items"]] == ["mul_alias", "other"] \
        or {s["name"] for s in symbols(mcp, namespace="Fixture::Sub")["items"]} == {"mul_alias", "other"}
    assert "Fixture::Sub" in call(mcp, "list_namespaces", limit=2000)["items"]

    # Two labels called mul_alias at the same address: the qualified name tells them apart.
    tool_error(mcp, "delete_label", "AMBIGUOUS_NAME", address=entry, name="mul_alias")
    gone = call(mcp, "delete_label", address=entry, name="Fixture::Sub::mul_alias")
    assert gone == {"address": entry, "name": "mul_alias", "namespace": "Fixture::Sub"}
    call(mcp, "delete_label", address=entry, name="mul_alias")
    call(mcp, "delete_label", address=entry, name="other")
    assert symbols(mcp, filter="mul_alias")["items"] == []
    tool_error(mcp, "delete_label", "NOT_FOUND", address=entry, name="mul_alias")
    assert http(backend, "POST", "delete_label", address=entry)["error"]["code"] == "MISSING_PARAMETER"


def test_label_errors(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    entry = fns["add_numbers"]
    before = symbols(mcp)
    tool_error(mcp, "create_label", "INVALID_PARAMETER", address=entry, name="bad name")
    tool_error(mcp, "create_label", "NAME_CONFLICT", address=entry, name="add_numbers")
    tool_error(mcp, "create_label", "BAD_ADDRESS", address="nope", name="x")
    tool_error(mcp, "create_label", "NOT_FOUND", address="0x0", name="x")
    tool_error(mcp, "create_label", "INVALID_PARAMETER", address=entry, name="x", namespace="A::::B")
    # The function's own symbol is not a label.
    tool_error(mcp, "delete_label", "INVALID_PARAMETER", address=entry, name="add_numbers")
    tool_error(mcp, "delete_label", "BAD_ADDRESS", address="nope", name="x")
    assert symbols(mcp) == before
    assert call(mcp, "get_function_by_address", address=entry)["name"] == "add_numbers"


# ---- Function attributes ---------------------------------------------------------------------------


def test_function_attributes_are_part_of_get_function_by_address(headless):
    _, _, mcp = headless
    entry = functions(mcp)["add_numbers"]
    info = call(mcp, "get_function_by_address", address=entry)
    assert info["no_return"] is False and info["inline"] is False and info["tags"] == []


def test_set_function_attributes_round_trip(headless):
    _, backend, mcp = headless
    entry = functions(mcp)["checksum"]
    original = call(mcp, "get_function_by_address", address=entry)
    done = call(mcp, "set_function_attributes", address=entry, no_return=True, inline=True,
                tags_add=["crypto", "hot", "crypto"])
    assert done["no_return"] is True and done["inline"] is True
    assert done["tags"] == ["crypto", "hot"]
    assert done["changes"] == ["no_return", "inline", "tag_added:crypto", "tag_added:hot"]
    assert done["function"]["address"] == entry
    seen = call(mcp, "get_function_by_address", address=entry)
    assert (seen["no_return"], seen["inline"], seen["tags"]) == (True, True, ["crypto", "hot"])
    assert {k: seen[k] for k in ("name", "signature", "body_size")} == {
        k: original[k] for k in ("name", "signature", "body_size")}

    # Only what is given changes; repeating is a no-op; removing a missing tag is ignored.
    partial = call(mcp, "set_function_attributes", address=entry, tags_remove=["hot", "absent"],
                   no_return=True)
    assert partial["changes"] == ["tag_removed:hot"] and partial["tags"] == ["crypto"]
    assert partial["inline"] is True and partial["no_return"] is True

    # Calling convention: unknown names are refused with the list of valid ones.
    bad = http(backend, "POST", "set_function_attributes", address=entry, calling_convention="nope")
    assert bad["error"]["code"] == "INVALID_PARAMETER" and "available:" in bad["error"]["message"]
    names = bad["error"]["message"].split("available: ")[1].split(", ")
    assert {"default", "unknown"} <= set(names)
    target = next(n for n in names if n not in ("default", "unknown", original["calling_convention"]))
    changed = call(mcp, "set_function_attributes", address=entry, calling_convention=target)
    assert changed["calling_convention"] == target and changed["changes"] == ["calling_convention"]
    assert call(mcp, "get_function_by_address", address=entry)["calling_convention"] == target

    # Put everything back.
    back = call(mcp, "set_function_attributes", address=entry, no_return=False, inline=False,
                calling_convention=original["calling_convention"], tags_remove=["crypto"])
    assert (back["no_return"], back["inline"], back["tags"]) == (False, False, [])
    assert back["calling_convention"] == original["calling_convention"]
    assert call(mcp, "get_function_by_address", address=entry) == original


def test_set_function_attributes_errors(headless):
    _, backend, mcp = headless
    entry = functions(mcp)["checksum"]
    original = call(mcp, "get_function_by_address", address=entry)
    tool_error(mcp, "set_function_attributes", "INVALID_PARAMETER", address=entry)
    tool_error(mcp, "set_function_attributes", "INVALID_PARAMETER", address=entry,
               tags_add=["a"], tags_remove=["a"])
    tool_error(mcp, "set_function_attributes", "INVALID_PARAMETER", address=entry, tags_add=[""])
    tool_error(mcp, "set_function_attributes", "INVALID_PARAMETER", address=entry, tags_add=["a,b"])
    tool_error(mcp, "set_function_attributes", "INVALID_PARAMETER", address=entry,
               tags_add=[str(i) for i in range(33)])
    tool_error(mcp, "set_function_attributes", "INVALID_PARAMETER", address=entry,
               calling_convention="no_such_convention")
    tool_error(mcp, "set_function_attributes", "BAD_ADDRESS", address="nope", no_return=True)
    tool_error(mcp, "set_function_attributes", "FUNCTION_NOT_FOUND", address="0x0", no_return=True)
    assert http(backend, "POST", "set_function_attributes", address=entry,
                no_return="maybe")["error"]["code"] == "INVALID_PARAMETER"
    assert call(mcp, "get_function_by_address", address=entry) == original


# ---- References ------------------------------------------------------------------------------------


def first_instruction(mcp, name: str) -> str:
    return call(mcp, "disassemble_function", address=functions(mcp)[name])["items"][0]["address"]


def test_add_and_remove_reference(headless):
    _, backend, mcp = headless
    source = first_instruction(mcp, "add_numbers")
    target = functions(mcp)["mul_numbers"]
    before = call(mcp, "get_xrefs_from", address=source)["items"]

    added = call(mcp, "add_reference", from_address=source, to_address=target, ref_type="DATA",
                 operand_index=0)
    assert added["created"] is True
    ref = added["reference"]
    assert ref["from"] == source and ref["to"] == target and ref["type"] == "DATA"
    assert ref["operand_index"] == 0 and ref["source"] == "USER_DEFINED"
    after = call(mcp, "get_xrefs_from", address=source)["items"]
    assert len(after) == len(before) + 1 and target in {x["to"] for x in after}
    assert source in {x["from"] for x in call(mcp, "get_xrefs_to", address=target)["items"]}

    # Same reference again: nothing happens; another type for the same triple is a conflict.
    assert call(mcp, "add_reference", from_address=source, to_address=target,
                ref_type="data")["created"] is False
    tool_error(mcp, "add_reference", "CONFLICT", from_address=source, to_address=target, ref_type="READ")

    removed = call(mcp, "remove_reference", from_address=source, to_address=target, operand_index=0)
    assert removed["from"] == source and removed["to"] == target
    assert call(mcp, "get_xrefs_from", address=source)["items"] == before
    tool_error(mcp, "remove_reference", "NOT_FOUND", from_address=source, to_address=target)

    # A target that is not mapped (a peripheral register) is fine; flow types too.
    peripheral = call(mcp, "add_reference", from_address=source, to_address="0x40021000",
                      ref_type="WRITE", operand_index=-1)
    assert peripheral["created"] and peripheral["reference"]["operand_index"] == -1
    call(mcp, "remove_reference", from_address=source, to_address="0x40021000", operand_index=-1)
    assert call(mcp, "get_xrefs_from", address=source)["items"] == before


def test_reference_errors(headless):
    _, backend, mcp = headless
    source = first_instruction(mcp, "add_numbers")
    target = functions(mcp)["mul_numbers"]
    before = call(mcp, "get_xrefs_from", address=source)["items"]
    reply = http(backend, "POST", "add_reference", from_address=source, to_address=target,
                 ref_type="NOT_A_TYPE")
    assert reply["error"]["code"] == "INVALID_PARAMETER" and "UNCONDITIONAL_CALL" in reply["error"]["message"]
    tool_error(mcp, "add_reference", "INVALID_PARAMETER", from_address=source, to_address=target,
               ref_type="DATA", operand_index=9)
    tool_error(mcp, "add_reference", "INVALID_PARAMETER", from_address=source, to_address=target,
               ref_type="DATA", operand_index=-2)
    tool_error(mcp, "add_reference", "BAD_ADDRESS", from_address="nope", to_address=target, ref_type="DATA")
    tool_error(mcp, "add_reference", "BAD_ADDRESS", from_address=source, to_address="nope", ref_type="DATA")
    tool_error(mcp, "add_reference", "NOT_FOUND", from_address="0x0", to_address=target, ref_type="DATA")
    inside = hex_addr(int(source, 16) + 1)
    lines = call(mcp, "disassemble_function", address=functions(mcp)["add_numbers"])["items"]
    if len(lines[0]["bytes"]) > 2:  # the first instruction is longer than one byte
        tool_error(mcp, "add_reference", "INVALID_PARAMETER", from_address=inside,
                   to_address=target, ref_type="DATA")
    assert http(backend, "POST", "add_reference", from_address=source,
                to_address=target)["error"]["code"] == "MISSING_PARAMETER"
    tool_error(mcp, "remove_reference", "BAD_ADDRESS", from_address="nope", to_address=target)
    assert call(mcp, "get_xrefs_from", address=source)["items"] == before


# ---- Call graph -------------------------------------------------------------------------------------


def top_function(fns: dict[str, str]) -> str:
    """`main` in the ELF; the PE keeps no name for it, but its entry point reaches everything."""
    return fns["main"] if "main" in fns else fns["entry"]


def graph(mcp, address: str, **args) -> dict:
    return call(mcp, "get_call_graph", address=address, **args)


def test_call_graph_callees_depths_and_edges(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    one = graph(mcp, fns["compute"], depth=1)
    assert one["root"]["name"] == "compute" and one["direction"] == "callees"
    names = {n["name"]: n for n in one["nodes"]}
    assert {"compute", "add_numbers", "mul_numbers"} <= set(names)
    assert names["compute"]["depth"] == 0 and names["add_numbers"]["depth"] == 1
    edges = {(e["from"], e["to"]) for e in one["edges"]}
    assert (fns["compute"], fns["add_numbers"]) in edges and (fns["compute"], fns["mul_numbers"]) in edges
    assert one["cycles"] == 0 and not any(e["cycle"] for e in one["edges"]) and not one["truncated"]

    top = top_function(fns)
    deep = graph(mcp, top, depth=8, max_nodes=500)
    deep_names = {n["name"]: n for n in deep["nodes"]}
    assert {"compute", "add_numbers", "mul_numbers", "checksum"} <= set(deep_names)
    assert deep_names["add_numbers"]["depth"] == deep_names["compute"]["depth"] + 1 >= 2
    assert deep["depth"] == 8 and deep["max_nodes"] == 500 and not deep["truncated"]
    assert deep["depth_limited"] is False
    # Every edge joins two listed nodes.
    listed = {n["address"] for n in deep["nodes"]}
    assert all(e["from"] in listed and e["to"] in listed for e in deep["edges"])
    # depth 1 from main stops before the second level and says so.
    shallow = graph(mcp, top, depth=1)
    assert shallow["depth_limited"] is True
    assert "add_numbers" not in {n["name"] for n in shallow["nodes"]}


def test_call_graph_callers(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    up = graph(mcp, fns["add_numbers"], direction="callers", depth=3)
    assert up["direction"] == "callers"
    names = {n["name"]: n for n in up["nodes"]}
    assert "compute" in names and names["compute"]["depth"] == 1
    # Edges still go from the caller to the callee.
    assert (fns["compute"], fns["add_numbers"]) in {(e["from"], e["to"]) for e in up["edges"]}
    assert "add_numbers" not in {
        n["name"] for n in graph(mcp, fns["add_numbers"], direction="callees")["nodes"]
        if n["depth"] > 0}


def test_call_graph_node_limit_marks_truncated(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    cut = graph(mcp, top_function(fns), depth=8, max_nodes=2)
    assert cut["truncated"] is True and len(cut["nodes"]) == 2
    listed = {n["address"] for n in cut["nodes"]}
    assert all(e["from"] in listed and e["to"] in listed for e in cut["edges"])
    whole = graph(mcp, top_function(fns), depth=8, max_nodes=1000)
    assert whole["truncated"] is False and len(whole["nodes"]) > 2


def test_call_graph_rejects_bad_bounds(headless):
    _, backend, mcp = headless
    entry = top_function(functions(mcp))
    tool_error(mcp, "get_call_graph", "depth must be between 1 and 10", address=entry, depth=11)
    tool_error(mcp, "get_call_graph", "depth must be between 1 and 10", address=entry, depth=100)
    tool_error(mcp, "get_call_graph", "INVALID_PARAMETER", address=entry, depth=0)
    tool_error(mcp, "get_call_graph", "INVALID_PARAMETER", address=entry, depth=-1)
    tool_error(mcp, "get_call_graph", "max_nodes must be between 1 and 1000", address=entry, max_nodes=1001)
    tool_error(mcp, "get_call_graph", "INVALID_PARAMETER", address=entry, max_nodes=0)
    tool_error(mcp, "get_call_graph", "BAD_ADDRESS", address="nope")
    tool_error(mcp, "get_call_graph", "FUNCTION_NOT_FOUND", address="0x0")
    assert http(backend, "GET", "call_graph", address=entry, direction="both")[
        "error"]["code"] == "INVALID_PARAMETER"
    assert http(backend, "GET", "call_graph", address=entry, depth="x")[
        "error"]["code"] == "INVALID_PARAMETER"
    assert len(graph(mcp, entry, depth=10)["nodes"]) >= 1


# x86-64 raw blob: A (0x00) and B (0x10) call each other, C (0x20) calls itself, D (0x30) is leaf.
CYCLE_BLOB = (
    bytes.fromhex("e80b000000c3") + bytes(10)      # A: call B; ret
    + bytes.fromhex("e8ebffffffc3") + bytes(10)    # B: call A; ret
    + bytes.fromhex("e8fbffffffc3") + bytes(10)    # C: call C; ret
    + bytes.fromhex("c3") + bytes(15)              # D: ret
)


@pytest.fixture(scope="module")
def cycles(tmp_path_factory):
    session, backend, mcp = raw_session(tmp_path_factory, "cycles", CYCLE_BLOB, "x86:LE:64:default")
    try:
        base = int(call(mcp, "list_segments")["items"][0]["start"], 16)
        for offset, name in ((0, "func_a"), (0x10, "func_b"), (0x20, "func_c"), (0x30, "func_d")):
            call(mcp, "create_function", address=hex_addr(base + offset), name=name)
        yield mcp, base
    finally:
        session.close()


def test_call_graph_detects_cycles_and_recursion(cycles):
    mcp, base = cycles
    a, b, c = (hex_addr(base + o) for o in (0, 0x10, 0x20))
    mutual = graph(mcp, a, depth=5)
    assert {n["name"] for n in mutual["nodes"]} == {"func_a", "func_b"}
    flags = {(e["from"], e["to"]): e["cycle"] for e in mutual["edges"]}
    assert set(flags) == {(int_to_addr(a), int_to_addr(b)), (int_to_addr(b), int_to_addr(a))}
    assert mutual["cycles"] == 1 and sum(flags.values()) == 1
    assert not mutual["truncated"]
    own = graph(mcp, c, depth=3)
    assert [n["name"] for n in own["nodes"]] == ["func_c"]
    assert [(e["from"], e["to"], e["cycle"]) for e in own["edges"]] == [
        (int_to_addr(c), int_to_addr(c), True)]
    assert own["cycles"] == 1
    up = graph(mcp, a, direction="callers", depth=5)
    assert {n["name"] for n in up["nodes"]} == {"func_a", "func_b"} and up["cycles"] == 1
    leaf = graph(mcp, hex_addr(base + 0x30))
    assert leaf["nodes"][0]["name"] == "func_d" and leaf["edges"] == [] and leaf["cycles"] == 0
    assert leaf["truncated"] is False and leaf["depth_limited"] is False


def int_to_addr(address: str) -> str:
    """Addresses come back zero-padded ("00000010"); compare numerically."""
    return f"{int(address, 16):08x}"


# ---- Function variables ---------------------------------------------------------------------------


def test_function_variables_lists_parameters_and_locals(headless):
    kind, _, mcp = headless
    fns = functions(mcp)
    result = call(mcp, "get_function_variables", address=fns["compute"])
    assert result["function"]["name"] == "compute" and result["truncated"] is False
    params = [v for v in result["variables"] if v["kind"] == "parameter"]
    assert [p["index"] for p in params] == list(range(len(params))) and len(params) == 2
    # The decompiler names the second parameter after the indirect tail call it feeds.
    assert params[0]["name"] == "param_1"
    assert result["variables"][: len(params)] == params, "parameters come first"
    for v in result["variables"]:
        assert set(v) == {"name", "type", "size", "kind", "index", "storage", "stack_offset", "register"}
        assert v["size"] > 0 and v["type"] and v["storage"]
        assert v["kind"] in ("parameter", "local")
    assert params[0]["register"] is not None and params[0]["stack_offset"] is None
    # The names are the ones rename_variable acts on.
    call(mcp, "rename_variable", function_address=fns["compute"], old_name="param_1", new_name="arg_x")
    try:
        names = [v["name"] for v in call(mcp, "get_function_variables", address=fns["compute"])["variables"]]
        assert "arg_x" in names and "param_1" not in names
    finally:
        call(mcp, "rename_variable", function_address=fns["compute"], old_name="arg_x", new_name="param_1")
    tool_error(mcp, "get_function_variables", "BAD_ADDRESS", address="nope")
    tool_error(mcp, "get_function_variables", "FUNCTION_NOT_FOUND", address="0x0")


def test_function_variables_of_a_function_with_locals(headless):
    _, _, mcp = headless
    result = call(mcp, "get_function_variables", address=functions(mcp)["checksum"])
    locals_ = [v for v in result["variables"] if v["kind"] == "local"]
    assert locals_, "checksum keeps a running sum in a local variable"
    assert all(v["index"] is None for v in locals_)
    assert [v["name"] for v in locals_] == sorted(v["name"] for v in locals_)


# ---- Jump tables ----------------------------------------------------------------------------------

# x86-64 PIC-style switch on edi (cases 0..3), the way compilers write it: zero-extend the index,
# bound it, load a 32-bit offset from the table and add the table address.
SWITCH_JMP = 0x15
SWITCH_CASES = (0x17, 0x1D, 0x23, 0x29)
SWITCH_DEFAULT = 0x2F
SWITCH_TABLE = 0x40
SWITCH_PLAIN = 0x50
SWITCH_BLOB = (
    bytes.fromhex("89f8")                                          # 00 mov eax,edi
    + bytes.fromhex("83f803")                                      # 02 cmp eax,3
    + bytes([0x77, SWITCH_DEFAULT - 0x07])                         # 05 ja default
    + bytes.fromhex("488d15") + struct.pack("<i", SWITCH_TABLE - 0x0E)  # 07 lea rdx,[rip+table]
    + bytes.fromhex("48630482")                                    # 0e movsxd rax,[rdx+rax*4]
    + bytes.fromhex("4801d0")                                      # 12 add rax,rdx
    + bytes.fromhex("ffe0")                                        # 15 jmp rax
    + b"".join(bytes.fromhex("b8") + struct.pack("<i", 10 + i) + bytes([0xC3]) for i in range(4))  # cases
    + bytes.fromhex("31c0c3")                                      # 2f default: xor eax,eax; ret
)
assert len(SWITCH_BLOB) == 0x32 and SWITCH_CASES[0] == 0x17 and SWITCH_DEFAULT == 0x2F
SWITCH_BLOB += bytes(SWITCH_TABLE - len(SWITCH_BLOB))
SWITCH_BLOB += struct.pack("<4i", *(case - SWITCH_TABLE for case in SWITCH_CASES))
SWITCH_BLOB += bytes(SWITCH_PLAIN - len(SWITCH_BLOB)) + bytes.fromhex("c3") + bytes(15)

ELF_BASE = 0x400000
ELF_CODE_OFFSET = 64 + 56


def wrap_elf(code: bytes) -> bytes:
    """A minimal x86-64 ELF (one read-execute segment, no sections) around `code`.

    The decompiler does not treat addresses near zero as pointers, so a switch needs real
    addresses, and a raw blob always lands at 0. The code starts at ELF_BASE + ELF_CODE_OFFSET."""
    total = ELF_CODE_OFFSET + len(code)
    header = b"ELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, ELF_BASE + ELF_CODE_OFFSET, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 1, 5, 0, ELF_BASE, ELF_BASE, total, total, 0x1000)
    assert len(header) == 64 and len(segment) == 56
    return header + segment + code


@pytest.fixture(scope="module")
def switch(tmp_path_factory):
    session, backend, mcp = raw_session(tmp_path_factory, "switch", wrap_elf(SWITCH_BLOB), None)
    try:
        assert int(call(mcp, "get_program_info")["image_base"], 16) == ELF_BASE
        base = ELF_BASE + ELF_CODE_OFFSET
        # The ELF loader already made a function of the entry point ("entry"): the switch.
        assert call(mcp, "get_function_by_address", address=hex_addr(base))["name"] == "entry"
        call(mcp, "create_function", address=hex_addr(base + SWITCH_PLAIN), name="never_a_switch")
        yield mcp, base
    finally:
        session.close()


def test_list_jump_tables_recovers_a_switch(switch):
    mcp, base = switch
    result = call(mcp, "list_jump_tables", address=hex_addr(base))
    assert result["function"]["name"] == "entry"
    assert len(result["tables"]) == 1
    table = result["tables"][0]
    assert int(table["switch_address"], 16) == base + SWITCH_JMP  # the jmp rax
    cases = [int(c["address"], 16) - base for c in table["cases"]]
    # The four cases, then the default target (which has no case value).
    assert cases == [*SWITCH_CASES, SWITCH_DEFAULT] and table["case_count"] == 5
    assert [c["value"] for c in table["cases"]] == [0, 1, 2, 3, None]
    assert table["truncated"] is False and isinstance(table["load_tables"], list)
    # The decompiler agrees: a real switch statement.
    code = call(mcp, "decompile_function_by_address", address=hex_addr(base))["code"]
    assert "switch(" in code


def test_list_jump_tables_is_empty_without_a_switch_and_checks_the_function(switch, headless):
    mcp, base = switch
    plain = call(mcp, "list_jump_tables", address=hex_addr(base + SWITCH_PLAIN))
    assert plain["function"]["name"] == "never_a_switch" and plain["tables"] == []
    tool_error(mcp, "list_jump_tables", "BAD_ADDRESS", address="nope")
    tool_error(mcp, "list_jump_tables", "FUNCTION_NOT_FOUND", address=hex_addr(base + SWITCH_TABLE))
    _, _, sample = headless
    assert call(sample, "list_jump_tables", address=functions(sample)["add_numbers"])["tables"] == []


def test_every_tool_answer_was_checked_against_its_schema(request):
    """The integration modules validate each real answer (see call()); this runs last and checks
    that, together, they exercised every tool that has an outputSchema."""
    from ghidra_mcp.schemas import OUTPUT_SHAPES
    from schema_check import VALIDATED

    modules = {item.module.__name__ for item in request.session.items}
    needed = {"test_headless_integration", "test_headless_open_binary_integration",
              "test_headless_re_tools"}
    if not needed <= modules:
        pytest.skip("needs the three integration modules in the same run")
    gui_only = {"get_current_address", "get_current_function"}  # no GUI in headless mode
    assert set(OUTPUT_SHAPES) - VALIDATED - gui_only == set()
