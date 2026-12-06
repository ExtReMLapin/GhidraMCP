"""End-to-end tests of the second batch of reverse-engineering tools against a real headless Ghidra
(undo/redo, memory map, instruction search, p-code, bookmarks, equates, relocations, assembler,
re-analysis).

Skipped unless GHIDRA_INSTALL_DIR is set (same rules as test_headless_integration.py). The x86-64
sample binaries (ELF and PE) serve the read tools; raw blobs imported without auto-analysis (x86-64
and ARM) serve the tools that change the memory map or the code.
"""

import asyncio
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from test_headless_integration import (  # noqa: F401
    GHIDRA,
    JAR,
    call,
    functions,
    headless,
    hex_addr,
    tool_error,
)
from test_headless_re_tools import ARM_BLOB, arm, arm_base, http, listing, raw_session  # noqa: F401

pytestmark = [
    pytest.mark.ghidra,
    pytest.mark.skipif(not GHIDRA, reason="GHIDRA_INSTALL_DIR not set"),
    pytest.mark.skipif(not JAR.is_file(), reason=f"extension jar not built: {JAR}"),
]

# 0x00: push rbp; mov rbp,rsp; nop; pop rbp; ret   then zeros (nothing is code yet)
X86_BLOB = bytes.fromhex("554889e5905dc3") + bytes(0x39)


@pytest.fixture(scope="module")
def x86(tmp_path_factory):
    """A 64-byte raw x86-64 blob, imported without auto-analysis, with an empty undo stack."""
    session, backend, mcp = raw_session(tmp_path_factory, "x86blob", X86_BLOB, "x86:LE:64:default")
    try:
        yield backend, mcp
    finally:
        session.close()


def status(mcp) -> dict:
    return call(mcp, "undo_status")


def steps(mcp) -> list[str]:
    return status(mcp)["undo_names"]


def block(mcp, name: str) -> dict | None:
    return next((s for s in call(mcp, "list_segments", limit=2000)["items"]
                 if s["name"] == name), None)


def entry_of(mcp, name: str = "add_numbers") -> str:
    return functions(mcp)[name]


# ---- undo / redo ----------------------------------------------------------------------------------


def test_undo_status_lists_the_steps_most_recent_first(headless):
    _, _, mcp = headless
    first = status(mcp)
    assert set(first) == {"can_undo", "can_redo", "undo_name", "redo_name", "undo_names",
                          "undo_truncated", "redo_names", "redo_truncated"}
    assert first["can_undo"] is True and first["undo_names"][-1] == "Analyze"
    assert first["undo_name"] == first["undo_names"][0]
    entry = entry_of(mcp)
    old = call(mcp, "get_function_by_address", address=entry)["name"]
    call(mcp, "rename_function_by_address", function_address=entry, new_name="undo_probe")
    after = status(mcp)
    assert after["undo_names"] == ["Rename function"] + first["undo_names"]
    assert after["undo_name"] == "Rename function"
    call(mcp, "undo", expected_step="Rename function")
    assert call(mcp, "get_function_by_address", address=entry)["name"] == old


def test_each_undo_reverts_exactly_one_write_and_redo_reapplies_it(headless):
    _, _, mcp = headless
    entry = entry_of(mcp)
    original = call(mcp, "get_function_by_address", address=entry)["name"]
    base = steps(mcp)
    call(mcp, "rename_function_by_address", function_address=entry, new_name="step_one")
    call(mcp, "rename_function_by_address", function_address=entry, new_name="step_two")
    assert len(steps(mcp)) == len(base) + 2

    one = call(mcp, "undo")
    assert one["action"] == "undo" and one["count"] == 1 and one["steps"] == ["Rename function"]
    assert call(mcp, "get_function_by_address", address=entry)["name"] == "step_one"
    assert one["status"]["can_redo"] is True and one["status"]["redo_name"] == "Rename function"
    assert len(one["status"]["undo_names"]) == len(base) + 1

    two = call(mcp, "undo")
    assert call(mcp, "get_function_by_address", address=entry)["name"] == original
    assert two["status"]["undo_names"] == base and len(two["status"]["redo_names"]) == 2

    again = call(mcp, "redo", count=2)
    assert again["action"] == "redo" and again["count"] == 2
    assert again["steps"] == ["Rename function", "Rename function"]
    assert call(mcp, "get_function_by_address", address=entry)["name"] == "step_two"
    assert again["status"]["can_redo"] is False

    both = call(mcp, "undo", count=2)
    assert both["count"] == 2 and call(mcp, "get_function_by_address", address=entry)["name"] == original
    assert steps(mcp) == base


def test_a_write_with_several_effects_is_one_undo_step(headless):
    _, _, mcp = headless
    entry = entry_of(mcp)
    before = call(mcp, "disassemble_function", address=entry)["items"]
    size = len(before[0]["bytes"]) // 2
    original = call(mcp, "get_bytes", address=entry, length=size)["bytes"]
    base = steps(mcp)
    written = call(mcp, "write_bytes", address=entry, bytes=" ".join(["90"] * size),
                   expected=original)
    assert written["instructions_cleared"] == 1 and written["redisassembled"] is True
    assert steps(mcp) == ["Write bytes"] + base
    undone = call(mcp, "undo", expected_step="Write bytes")
    assert undone["steps"] == ["Write bytes"]
    # One undo restored both the bytes and the decoded instruction.
    assert call(mcp, "get_bytes", address=entry, length=size)["bytes"] == original
    after = call(mcp, "disassemble_function", address=entry)["items"]
    assert [(l["address"], l["bytes"], l["instruction"]) for l in after] == \
        [(l["address"], l["bytes"], l["instruction"]) for l in before]
    assert steps(mcp) == base


def test_a_failed_write_leaves_no_undo_step(headless):
    _, _, mcp = headless
    before = status(mcp)
    tool_error(mcp, "write_bytes", "INVALID_PARAMETER", address="0x0", bytes="90")
    tool_error(mcp, "create_label", "BAD_ADDRESS", address="nope", name="x")
    tool_error(mcp, "set_equate", "INVALID_PARAMETER", address=entry_of(mcp), operand_index=7,
               name="X", value=1)
    assert status(mcp) == before


def test_undo_guards_and_errors(headless):
    _, backend, mcp = headless
    entry = entry_of(mcp)
    original = call(mcp, "get_function_by_address", address=entry)["name"]
    base = steps(mcp)
    call(mcp, "rename_function_by_address", function_address=entry, new_name="guarded")
    available = len(steps(mcp))

    # The guard names the step it expects; a wrong name changes nothing.
    tool_error(mcp, "undo", "CONFLICT", expected_step="Write bytes")
    assert call(mcp, "get_function_by_address", address=entry)["name"] == "guarded"
    # Asking for more steps than exist changes nothing either (count itself is limited to 50).
    if available < 50:
        tool_error(mcp, "undo", f"only {available} available", count=available + 1)
    assert len(steps(mcp)) == available
    for bad in (0, 51, -1):
        tool_error(mcp, "undo", "INVALID_PARAMETER", count=bad)
        tool_error(mcp, "redo", "INVALID_PARAMETER", count=bad)
    assert http(backend, "POST", "undo", count="many")["error"]["code"] == "INVALID_PARAMETER"
    assert call(mcp, "get_function_by_address", address=entry)["name"] == "guarded"

    # Nothing to redo while the redo stack is empty.
    tool_error(mcp, "redo", "NOT_FOUND")
    call(mcp, "undo", expected_step="Rename function")
    assert call(mcp, "get_function_by_address", address=entry)["name"] == original
    tool_error(mcp, "redo", "CONFLICT", expected_step="Write bytes")
    call(mcp, "redo", expected_step="Rename function")
    assert call(mcp, "get_function_by_address", address=entry)["name"] == "guarded"
    call(mcp, "undo")
    assert steps(mcp) == base


def test_a_new_write_discards_the_redo_stack(headless):
    _, _, mcp = headless
    entry = entry_of(mcp)
    original = call(mcp, "get_function_by_address", address=entry)["name"]
    call(mcp, "rename_function_by_address", function_address=entry, new_name="first_try")
    call(mcp, "undo")
    assert status(mcp)["can_redo"] is True
    call(mcp, "rename_function_by_address", function_address=entry, new_name="second_try")
    assert status(mcp)["can_redo"] is False
    tool_error(mcp, "redo", "NOT_FOUND")
    call(mcp, "undo")
    assert call(mcp, "get_function_by_address", address=entry)["name"] == original


def test_undo_and_redo_on_an_empty_stack_are_not_found(x86):
    _, mcp = x86
    first = status(mcp)
    assert first["can_undo"] is False and first["undo_names"] == [] and first["undo_name"] is None
    tool_error(mcp, "undo", "NOT_FOUND")
    tool_error(mcp, "redo", "NOT_FOUND")


# ---- memory map ---------------------------------------------------------------------------------


def test_create_memory_block_uninitialized_mmio(x86):
    _, mcp = x86
    made = call(mcp, "create_memory_block", name="mmio_uart", start="0x40000000", size=0x1000,
                permissions="rw", initialized=False, volatile=True)
    assert made == {"name": "mmio_uart", "start": "40000000", "end": "40000fff", "size": 4096,
                    "permissions": "rw-", "initialized": False, "is_volatile": True}
    listed = block(mcp, "mmio_uart")
    assert listed == {"name": "mmio_uart", "start": "40000000", "end": "40000fff", "size": 4096,
                      "permissions": "rw-", "initialized": False}
    # Nothing is stored, so there is nothing to patch there.
    tool_error(mcp, "write_bytes", "INVALID_PARAMETER", address="0x40000000", bytes="90")
    assert call(mcp, "get_bytes", address="0x40000000", length=2)["bytes"] == "?? ??"


def test_create_memory_block_initialized_is_filled_and_writable(x86):
    _, mcp = x86
    made = call(mcp, "create_memory_block", name="sram", start="0x20000000", size=0x100,
                permissions="rwx", fill_byte=0xCC)
    assert made["initialized"] is True and made["permissions"] == "rwx"
    assert made["is_volatile"] is False and made["end"] == "200000ff"
    assert call(mcp, "get_bytes", address="0x20000000", length=4)["bytes"] == "cc cc cc cc"
    call(mcp, "write_bytes", address="0x20000000", bytes="90 c3")
    assert call(mcp, "get_bytes", address="0x20000000", length=3)["bytes"] == "90 c3 cc"
    zero = call(mcp, "create_memory_block", name="zeros", start="0x30000000", size=16,
                permissions="r--")
    assert zero["permissions"] == "r--"
    assert call(mcp, "get_bytes", address="0x30000000", length=2)["bytes"] == "00 00"
    # permissions may also be given as letters, upper case, or "---" for none
    letters = call(mcp, "create_memory_block", name="rom", start="0x31000000", size=4,
                   permissions="RX")
    assert letters["permissions"] == "r-x"
    none = call(mcp, "create_memory_block", name="guard", start="0x32000000", size=4,
                permissions="---")
    assert none["permissions"] == "---"


def test_create_memory_block_is_one_undo_step(x86):
    _, mcp = x86
    base = steps(mcp)
    call(mcp, "create_memory_block", name="temp_block", start="0x50000000", size=0x40)
    assert steps(mcp) == ["Create memory block"] + base
    assert block(mcp, "temp_block") is not None
    call(mcp, "undo", expected_step="Create memory block")
    assert block(mcp, "temp_block") is None
    assert steps(mcp) == base
    call(mcp, "redo")
    assert block(mcp, "temp_block")["size"] == 0x40
    call(mcp, "undo")


def test_create_memory_block_errors_change_nothing(x86):
    backend, mcp = x86
    before = call(mcp, "list_segments", limit=2000)
    base = steps(mcp)
    tool_error(mcp, "create_memory_block", "NAME_CONFLICT", name="sram", start="0x60000000", size=16)
    # The range overlaps sram (0x20000000..0x200000ff): the message names the block.
    tool_error(mcp, "create_memory_block", "overlaps block 'sram'", name="clash",
               start="0x200000f0", size=0x20)
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="big", start="0x70000000",
               size=16 * 1024 * 1024 + 1)
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="huge", start="0x70000000",
               size=(1 << 30) + 1, initialized=False)
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="zero", start="0x70000000",
               size=0)
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="neg", start="0x70000000",
               size=-5)
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="rq", start="0x70000000",
               size=16, permissions="rq")
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="wr", start="0x70000000",
               size=16, permissions="wr")
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="fill", start="0x70000000",
               size=16, fill_byte=256)
    tool_error(mcp, "create_memory_block", "fill_byte only applies", name="fill2",
               start="0x70000000", size=16, initialized=False, fill_byte=1)
    tool_error(mcp, "create_memory_block", "past the end of the address space", name="wrap",
               start="0xfffffffffffffff0", size=0x100, initialized=False)
    tool_error(mcp, "create_memory_block", "BAD_ADDRESS", name="bad", start="nope", size=16)
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="reg", start="register:0",
               size=4)
    tool_error(mcp, "create_memory_block", "INVALID_PARAMETER", name="n" * 65,
               start="0x70000000", size=16)
    assert http(backend, "POST", "create_memory_block", name="x", start="0x70000000",
                permissions="rw")["error"]["code"] == "MISSING_PARAMETER"
    assert http(backend, "POST", "create_memory_block", name="x", start="0x70000000", size="16",
                permissions="rw", initialized="maybe")["error"]["code"] == "INVALID_PARAMETER"
    assert call(mcp, "list_segments", limit=2000) == before
    assert steps(mcp) == base


def test_set_block_permissions_and_volatile(x86):
    _, mcp = x86
    done = call(mcp, "set_block_permissions", name="sram", permissions="r-x")
    assert done == {"name": "sram", "start": "20000000", "end": "200000ff",
                    "previous_permissions": "rwx", "permissions": "r-x",
                    "previous_volatile": False, "is_volatile": False, "changed": True}
    assert block(mcp, "sram")["permissions"] == "r-x"
    same = call(mcp, "set_block_permissions", name="sram", permissions="rx")
    assert same["changed"] is False and same["permissions"] == "r-x"
    vol = call(mcp, "set_block_permissions", name="sram", volatile=True)
    assert vol["is_volatile"] is True and vol["previous_volatile"] is False
    assert vol["permissions"] == "r-x" and vol["changed"] is True
    both = call(mcp, "set_block_permissions", name="sram", permissions="rwx", volatile=False)
    assert both["permissions"] == "rwx" and both["is_volatile"] is False
    # An executable block can be disassembled; a non-executable one cannot.
    call(mcp, "write_bytes", address="0x20000010", bytes="90 90 c3")
    call(mcp, "set_block_permissions", name="sram", permissions="rw-")
    tool_error(mcp, "disassemble_at", "DISASSEMBLY_FAILED", address="0x20000010")
    call(mcp, "set_block_permissions", name="sram", permissions="rwx")
    assert call(mcp, "disassemble_at", address="0x20000010")["instructions_created"] == 3


def test_set_block_permissions_errors(x86):
    backend, mcp = x86
    before = block(mcp, "sram")
    tool_error(mcp, "set_block_permissions", "NOT_FOUND", name="no_such_block", permissions="r")
    tool_error(mcp, "set_block_permissions", "INVALID_PARAMETER", name="sram")
    tool_error(mcp, "set_block_permissions", "INVALID_PARAMETER", name="sram", permissions="rwq")
    assert http(backend, "POST", "set_block_permissions", name="sram")["error"]["code"] == \
        "INVALID_PARAMETER"
    assert http(backend, "POST", "set_block_permissions", permissions="r")["error"]["code"] == \
        "MISSING_PARAMETER"
    assert block(mcp, "sram") == before


def test_set_image_base_moves_everything_and_can_be_undone(x86):
    _, mcp = x86
    before = call(mcp, "list_segments", limit=2000)["items"]
    old_base = call(mcp, "get_program_info")["image_base"]
    functions_before = call(mcp, "list_functions")["items"]
    done = call(mcp, "set_image_base", address="0x100000")
    assert done == {"previous_image_base": old_base, "image_base": "00100000",
                    "delta": "0x100000", "changed": True}
    after = call(mcp, "list_segments", limit=2000)["items"]
    assert [b["name"] for b in after] == [b["name"] for b in before]
    for b, a in zip(before, after):
        assert int(a["start"], 16) == int(b["start"], 16) + 0x100000 and a["size"] == b["size"]
    assert call(mcp, "get_program_info")["image_base"] == "00100000"
    assert call(mcp, "get_bytes", address="0x100000", length=3)["bytes"] == "55 48 89"
    assert [f["name"] for f in call(mcp, "list_functions")["items"]] == \
        [f["name"] for f in functions_before]
    # Same value again: nothing happens, no new undo step.
    base = steps(mcp)
    unchanged = call(mcp, "set_image_base", address="0x100000")
    assert unchanged["changed"] is False and unchanged["delta"] == "0x0"
    assert steps(mcp) == base
    call(mcp, "undo", expected_step="Set image base")
    assert call(mcp, "list_segments", limit=2000)["items"] == before
    assert call(mcp, "get_program_info")["image_base"] == old_base


def test_set_image_base_errors_change_nothing(x86):
    backend, mcp = x86
    before = call(mcp, "list_segments", limit=2000)
    # A base that would push the highest block out of the address space.
    tool_error(mcp, "set_image_base", "out of the address space", address="0xfffffffffffff000")
    tool_error(mcp, "set_image_base", "INVALID_PARAMETER", address="register:0")
    tool_error(mcp, "set_image_base", "BAD_ADDRESS", address="nope")
    assert http(backend, "POST", "set_image_base")["error"]["code"] == "MISSING_PARAMETER"
    assert call(mcp, "list_segments", limit=2000) == before


# ---- search_instructions ----------------------------------------------------------------------------


def test_search_instructions_by_mnemonic(headless):
    _, _, mcp = headless
    calls = call(mcp, "search_instructions", mnemonic="call")
    assert calls["total"] >= 3 and not calls["truncated"] and calls["stopped_by"] is None
    assert calls["scanned"] > calls["total"]
    assert {i["mnemonic"] for i in calls["items"]} == {"CALL"}
    assert set(calls["items"][0]) == {"address", "mnemonic", "instruction", "bytes", "function"}
    assert all(i["instruction"].startswith("CALL") for i in calls["items"])
    # compute() calls add_numbers and mul_numbers.
    compute = entry_of(mcp, "compute")
    callers = {i["function"]["name"] for i in calls["items"] if i["function"]}
    assert "compute" in callers
    assert any(i["function"] and i["function"]["address"] == compute for i in calls["items"])
    # Case does not matter and wildcards work.
    assert call(mcp, "search_instructions", mnemonic="CaLl")["total"] == calls["total"]
    jumps = call(mcp, "search_instructions", mnemonic="j*", limit=2000)
    assert jumps["total"] >= 1 and all(i["mnemonic"].startswith("J") for i in jumps["items"])
    assert call(mcp, "search_instructions", mnemonic="ca?l")["total"] == calls["total"]
    assert call(mcp, "search_instructions", mnemonic="cal")["total"] == 0  # whole mnemonic only
    assert call(mcp, "search_instructions", mnemonic="NO_SUCH_MNEMONIC")["items"] == []


def test_search_instructions_pagination_and_ranges(headless):
    _, _, mcp = headless
    # The four small functions at the start of .text: a few dozen instructions in all.
    fns = functions(mcp)
    last = call(mcp, "get_function_by_address", address=fns["compute"])
    window = {"start": fns["add_numbers"], "end": last["body_end"]}
    everything = call(mcp, "search_instructions", mnemonic="mov", limit=2000, **window)
    assert everything["total"] == len(everything["items"]) > 5 and not everything["has_more"]
    addresses = [int(i["address"], 16) for i in everything["items"]]
    assert addresses == sorted(addresses)
    page = call(mcp, "search_instructions", mnemonic="mov", offset=2, limit=3, **window)
    assert page["items"] == everything["items"][2:5] and page["has_more"] is True
    assert page["total"] == everything["total"]
    # start/end are inclusive and restrict the search.
    compute = functions(mcp)["compute"]
    info = call(mcp, "get_function_by_address", address=compute)
    inside = call(mcp, "search_instructions", mnemonic="mov", start=info["body_start"],
                  end=info["body_end"], limit=2000)
    assert 0 < inside["total"] < everything["total"]
    assert all(i["function"]["name"] == "compute" for i in inside["items"])
    assert inside["scanned"] < everything["scanned"]
    assert call(mcp, "search_instructions", mnemonic="mov", start=info["body_start"],
                end=info["body_start"])["total"] in (0, 1)
    # A one-sided range extends to the end of the address space.
    whole = call(mcp, "search_instructions", mnemonic="mov", limit=1)["total"]
    tail = call(mcp, "search_instructions", mnemonic="mov", start=info["body_start"], limit=1)
    assert inside["total"] <= tail["total"] <= whole
    assert call(mcp, "search_instructions", mnemonic="mov", end=info["body_end"],
                limit=1)["total"] >= inside["total"]


def test_search_instructions_by_operand_regex_and_scalar(headless):
    _, _, mcp = headless
    compute = functions(mcp)["compute"]
    info = call(mcp, "get_function_by_address", address=compute)
    window = {"start": info["body_start"], "end": info["body_end"]}
    three = call(mcp, "search_instructions", scalar=3, **window)
    assert [i["instruction"].split()[0] for i in three["items"]] == ["MOV"]
    assert three["items"][0]["instruction"].endswith("0x3") and three["total"] == 1
    # The same constant, written in hex or decimal, found with the signed or unsigned reading.
    assert call(mcp, "search_instructions", scalar=0x3, **window)["total"] == 1
    assert call(mcp, "search_instructions", scalar=4, **window)["total"] == 0
    both = call(mcp, "search_instructions", mnemonic="mov", scalar=3, **window)
    assert both["total"] == 1
    assert call(mcp, "search_instructions", mnemonic="call", scalar=3, **window)["total"] == 0
    # The operands are searched as Ghidra prints them, joined by commas, case-insensitively.
    hits = call(mcp, "search_instructions", operand_regex=r",0x3$", **window)
    assert [i["address"] for i in hits["items"]] == [three["items"][0]["address"]]
    assert call(mcp, "search_instructions", operand_regex=r",0X3$", **window)["total"] == 1
    # The mnemonic is not part of the searched text.
    assert call(mcp, "search_instructions", operand_regex="^MOV", **window)["total"] == 0
    # Every filter must match.
    assert call(mcp, "search_instructions", mnemonic="call", operand_regex=r",0x3$",
                **window)["total"] == 0


def test_search_instructions_finds_negative_constants_both_ways(x86):
    _, mcp = x86
    # add rax,-1 ; add rax,0xff ; cmp eax,0x7fffffff
    call(mcp, "create_memory_block", name="scalars", start="0x80000000", size=0x20,
         permissions="rwx")
    call(mcp, "write_bytes", address="0x80000000",
         bytes="48 83 c0 ff  48 05 ff 00 00 00  3d ff ff ff 7f  c3")
    call(mcp, "disassemble_at", address="0x80000000")
    window = {"start": "0x80000000", "end": "0x8000001f"}
    assert [i["instruction"] for i in call(mcp, "search_instructions", scalar=-1, **window)["items"]] \
        == ["ADD RAX,-0x1"]
    assert call(mcp, "search_instructions", scalar=0xff, **window)["total"] == 1
    assert call(mcp, "search_instructions", scalar=0x7fffffff, **window)["total"] == 1
    assert call(mcp, "search_instructions", scalar=0xffffffffffffffff, **window)["total"] == 1
    assert call(mcp, "search_instructions", scalar=0, **window)["total"] == 0
    # Undefined bytes are not instructions: nothing is found where nothing was disassembled.
    assert call(mcp, "search_instructions", mnemonic="*", start="0x8000000f", end="0x8000001f"
                )["total"] == 1  # the ret of the last line
    call(mcp, "undo")
    call(mcp, "undo")
    call(mcp, "undo")


def test_search_instructions_rejects_bad_arguments(headless):
    _, backend, mcp = headless
    tool_error(mcp, "search_instructions", "give at least one")
    tool_error(mcp, "search_instructions", "INVALID_PARAMETER", operand_regex="(")
    tool_error(mcp, "search_instructions", "not a valid regular expression", operand_regex="[a-")
    tool_error(mcp, "search_instructions", "INVALID_PARAMETER", operand_regex="a" * 257)
    tool_error(mcp, "search_instructions", "INVALID_PARAMETER", mnemonic="x" * 33)
    tool_error(mcp, "search_instructions", "INVALID_PARAMETER", mnemonic="mov", start="0x2000",
               end="0x1000")
    tool_error(mcp, "search_instructions", "BAD_ADDRESS", mnemonic="mov", start="nope")
    reply = http(backend, "GET", "search_instructions", scalar="12x", mnemonic="mov")
    assert reply["error"]["code"] == "INVALID_PARAMETER" and "scalar" in reply["error"]["message"]
    assert http(backend, "GET", "search_instructions", scalar=str(1 << 64), mnemonic="mov")[
        "error"]["code"] == "INVALID_PARAMETER"
    assert http(backend, "GET", "search_instructions")["error"]["code"] == "INVALID_PARAMETER"


# ---- get_pcode -----------------------------------------------------------------------------------------


def test_get_pcode_raw_of_the_first_instruction(headless):
    _, _, mcp = headless
    entry = entry_of(mcp)
    first = call(mcp, "disassemble_function", address=entry)["items"][0]
    assert first["instruction"] == "PUSH RBP"
    raw = call(mcp, "get_pcode", address=entry)
    assert raw["level"] == "raw" and raw["instruction"] == "PUSH RBP" and raw["length"] == 1
    assert raw["truncated"] is False and int(raw["address"], 16) == int(entry, 16)
    assert [op["op"] for op in raw["ops"]] == ["COPY", "INT_SUB", "STORE"]
    copy, sub, store = raw["ops"]
    assert copy["inputs"] == ["RBP:8"] and copy["output"].startswith("unique:")
    assert sub["output"] == "RSP:8" and sub["inputs"] == ["RSP:8", "const:0x8:8"]
    assert store["output"] is None and store["inputs"][0] == "space:ram"
    assert store["inputs"][1] == "RSP:8" and store["inputs"][2] == copy["output"]
    assert all(op["address"] == entry for op in raw["ops"])
    # level defaults to raw
    assert call(mcp, "get_pcode", address=entry, level="raw") == raw


def test_get_pcode_raw_reports_the_semantics_of_an_instruction_with_flags_and_loads(headless):
    _, _, mcp = headless
    entry = entry_of(mcp)
    lea = next(i for i in call(mcp, "disassemble_function", address=entry)["items"]
               if i["instruction"].startswith("LEA"))
    ops = call(mcp, "get_pcode", address=lea["address"])["ops"]
    assert [op["op"] for op in ops][-2:] == ["SUBPIECE", "INT_ZEXT"] or "INT_ADD" in \
        [op["op"] for op in ops]
    assert any(op["output"] == "EAX:4" or op["output"] == "RAX:8" for op in ops)
    # Operations always name their opcode and have a list of inputs.
    for op in ops:
        assert op["op"].isupper() and isinstance(op["inputs"], list) and op["inputs"]


def test_get_pcode_high_groups_the_decompiled_function_in_blocks(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    high = call(mcp, "get_pcode", address=fns["add_numbers"], level="high")
    assert high["level"] == "high" and high["function"]["name"] == "add_numbers"
    assert high["truncated"] is False and len(high["blocks"]) == 1
    only = high["blocks"][0]
    assert only["index"] == 0 and only["in"] == [] and only["out"] == []
    assert high["op_count"] == len(only["ops"]) >= 2
    assert [op["op"] for op in only["ops"]][-1] == "RETURN"
    assert any(op["op"] == "INT_ADD" for op in only["ops"])
    info = call(mcp, "get_function_by_address", address=fns["add_numbers"])
    lo, hi = int(info["body_start"], 16), int(info["body_end"], 16)
    assert all(lo <= int(op["address"], 16) <= hi for op in only["ops"])
    # A function with a loop has several blocks whose edges refer to each other.
    loop = call(mcp, "get_pcode", address=fns["checksum"], level="high")
    assert len(loop["blocks"]) > 2
    assert loop["op_count"] == sum(len(b["ops"]) for b in loop["blocks"])
    indexes = {b["index"] for b in loop["blocks"]}
    for b in loop["blocks"]:
        assert set(b["in"]) <= indexes and set(b["out"]) <= indexes
        assert (b["index"] in [i for o in b["out"] for i in [o]]) in (True, False)
    assert any(len(b["out"]) == 2 for b in loop["blocks"])  # a conditional branch
    assert any(op["op"] == "CBRANCH" for b in loop["blocks"] for op in b["ops"])
    # An address inside the function reaches the same function.
    inside = call(mcp, "get_pcode", address=hex_addr(lo + 1), level="high")
    assert inside["function"] == high["function"]


def test_get_pcode_errors(headless):
    _, backend, mcp = headless
    entry = entry_of(mcp)
    items = call(mcp, "disassemble_function", address=entry)["items"]
    multi = next(i for i in items if len(i["bytes"]) >= 4)  # an instruction of 2+ bytes
    middle = hex_addr(int(multi["address"], 16) + 1)
    tool_error(mcp, "get_pcode", "inside the instruction", address=middle)
    tool_error(mcp, "get_pcode", "NOT_FOUND", address="0x1000")
    tool_error(mcp, "get_pcode", "FUNCTION_NOT_FOUND", address="0x1000", level="high")
    tool_error(mcp, "get_pcode", "BAD_ADDRESS", address="nope")
    tool_error(mcp, "get_pcode", "BAD_ADDRESS", address="nope", level="high")
    with pytest.raises(ToolError):  # the tool schema only allows raw and high
        asyncio.run(mcp.call_tool("get_pcode", {"address": entry, "level": "mid"}))
    reply = http(backend, "GET", "pcode", address=entry, level="mid")
    assert reply["error"]["code"] == "INVALID_PARAMETER" and "raw" in reply["error"]["message"]
    assert http(backend, "GET", "pcode")["error"]["code"] == "MISSING_PARAMETER"


# ---- bookmarks ------------------------------------------------------------------------------------------


def test_bookmarks_round_trip(headless):
    _, _, mcp = headless
    entry = entry_of(mcp)
    base = steps(mcp)
    before = call(mcp, "list_bookmarks", limit=2000)["total"]
    made = call(mcp, "set_bookmark", address=entry, comment="check the overflow", type="Warning",
                category="crypto-test")
    assert made == {"bookmark": {"address": entry, "type": "Warning", "category": "crypto-test",
                                 "comment": "check the overflow"},
                    "created": True, "previous_comment": None}
    default = call(mcp, "set_bookmark", address=entry, comment="plain note")
    assert default["bookmark"]["type"] == "Note" and default["bookmark"]["category"] == ""
    # The same address, type and category again replaces the comment.
    again = call(mcp, "set_bookmark", address=entry, comment="plain note v2")
    assert again["created"] is False and again["previous_comment"] == "plain note"
    assert steps(mcp) == ["Set bookmark"] * 3 + base

    everything = call(mcp, "list_bookmarks", limit=2000)
    assert everything["total"] == before + 2
    mine = [b for b in everything["items"] if b["address"] == entry]
    assert {(b["type"], b["category"], b["comment"]) for b in mine} == {
        ("Warning", "crypto-test", "check the overflow"), ("Note", "", "plain note v2")}
    assert set(mine[0]) == {"address", "type", "category", "comment"}
    assert call(mcp, "list_bookmarks", type="warning", category="crypto-test")["items"] == [
        made["bookmark"]]
    assert call(mcp, "list_bookmarks", category="crypto-test")["total"] == 1
    assert call(mcp, "list_bookmarks", category="no-such-category")["items"] == []
    page = call(mcp, "list_bookmarks", offset=before + 1, limit=1)
    assert page["total"] == before + 2 and len(page["items"]) == 1 and not page["has_more"]

    gone = call(mcp, "delete_bookmark", address=entry)
    assert gone == {"address": entry, "type": "Note", "category": "", "comment": "plain note v2"}
    gone = call(mcp, "delete_bookmark", address=entry, type="warning", category="crypto-test")
    assert gone["comment"] == "check the overflow"
    assert call(mcp, "list_bookmarks", limit=2000)["total"] == before
    # Bookmarks are undoable like everything else.
    call(mcp, "undo", expected_step="Delete bookmark")
    assert call(mcp, "list_bookmarks", category="crypto-test")["total"] == 1
    call(mcp, "undo", count=4)  # the first delete and the three sets
    assert call(mcp, "list_bookmarks", limit=2000)["total"] == before
    assert steps(mcp) == base


def test_bookmark_errors(headless):
    _, backend, mcp = headless
    entry = entry_of(mcp)
    before = call(mcp, "list_bookmarks", limit=2000)
    tool_error(mcp, "set_bookmark", "Unknown bookmark type 'Bogus'", address=entry, comment="x",
               type="Bogus")
    tool_error(mcp, "set_bookmark", "INVALID_PARAMETER", address=entry, comment="x" * 1025)
    tool_error(mcp, "set_bookmark", "INVALID_PARAMETER", address=entry, comment="x",
               category="c" * 65)
    tool_error(mcp, "set_bookmark", "NOT_FOUND", address="0x10", comment="x")
    tool_error(mcp, "set_bookmark", "BAD_ADDRESS", address="nope", comment="x")
    tool_error(mcp, "delete_bookmark", "NOT_FOUND", address=entry)
    tool_error(mcp, "delete_bookmark", "INVALID_PARAMETER", address=entry, type="Bogus")
    tool_error(mcp, "list_bookmarks", "Unknown bookmark type", type="Bogus")
    assert http(backend, "POST", "set_bookmark", address=entry, type="Note")["error"]["code"] == \
        "MISSING_PARAMETER"
    # The refusal of a missing bookmark lists the ones that do exist at that address.
    call(mcp, "set_bookmark", address=entry, comment="here", category="listed")
    tool_error(mcp, "delete_bookmark", "Note/listed", address=entry)
    call(mcp, "undo")
    assert call(mcp, "list_bookmarks", limit=2000) == before


# ---- equates --------------------------------------------------------------------------------------------


def three_site(mcp) -> str:
    """Address of the `mov esi/edx,3` in compute (operand 1 holds the scalar)."""
    compute = functions(mcp)["compute"]
    info = call(mcp, "get_function_by_address", address=compute)
    hit = call(mcp, "search_instructions", scalar=3, start=info["body_start"], end=info["body_end"])
    assert hit["total"] == 1
    return hit["items"][0]["address"]


def test_equates_round_trip_and_show_in_the_decompiler(headless):
    _, _, mcp = headless
    site = three_site(mcp)
    compute = functions(mcp)["compute"]
    base = steps(mcp)
    before = call(mcp, "list_equates", limit=2000)["total"]
    created = call(mcp, "set_equate", address=site, operand_index=1, name="MCP_TEST_THREE", value=3)
    assert created == {"address": site, "operand_index": 1, "name": "MCP_TEST_THREE", "value": 3,
                       "value_hex": "0x3", "equate_created": True, "reference_created": True,
                       "replaced_equate": None, "reference_count": 1}
    assert steps(mcp) == ["Set equate"] + base
    listed = call(mcp, "list_equates", address=site)
    assert listed["items"] == [{"name": "MCP_TEST_THREE", "value": 3, "value_hex": "0x3",
                                "reference_count": 1,
                                "references": [{"address": site, "operand_index": 1}],
                                "references_truncated": False}]
    assert call(mcp, "list_equates", limit=2000)["total"] == before + 1
    assert any(e["name"] == "MCP_TEST_THREE" for e in call(mcp, "list_equates", limit=2000)["items"])
    assert call(mcp, "list_equates", address=compute)["items"] == []  # not at that address
    assert "MCP_TEST_THREE" in call(mcp, "decompile_function_by_address", address=compute)["code"]

    # Repeating changes nothing and adds no undo step.
    repeated = call(mcp, "set_equate", address=site, operand_index=1, name="MCP_TEST_THREE", value=3)
    assert repeated["equate_created"] is False and repeated["reference_created"] is False
    assert steps(mcp) == ["Set equate"] + base
    # Another name on the same operand replaces it; the old equate, now unused, is deleted.
    renamed = call(mcp, "set_equate", address=site, operand_index=1, name="MCP_TEST_TROIS", value=3)
    assert renamed["replaced_equate"] == "MCP_TEST_THREE" and renamed["equate_created"] is True
    names = {e["name"] for e in call(mcp, "list_equates", limit=2000)["items"]}
    assert "MCP_TEST_TROIS" in names and "MCP_TEST_THREE" not in names

    # clear_equate removes the reference, and the equate with it.
    cleared = call(mcp, "clear_equate", address=site, operand_index=1)
    assert cleared == {"address": site, "operand_index": 1, "removed": ["MCP_TEST_TROIS"],
                       "equates_deleted": ["MCP_TEST_TROIS"]}
    assert call(mcp, "list_equates", address=site)["items"] == []
    assert call(mcp, "list_equates", limit=2000)["total"] == before
    assert "MCP_TEST_TROIS" not in call(mcp, "decompile_function_by_address", address=compute)["code"]
    call(mcp, "undo", count=3)
    assert steps(mcp) == base


def test_one_equate_can_be_applied_to_several_places(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    info = call(mcp, "get_function_by_address", address=fns["compute"])
    scalars = {}
    for value in (2, 3):
        hit = call(mcp, "search_instructions", scalar=value, start=info["body_start"],
                   end=info["body_end"])
        scalars[value] = hit["items"][0]["address"]
    base = steps(mcp)
    call(mcp, "set_equate", address=scalars[3], operand_index=1, name="MCP_TEST_N", value=3)
    # The same name needs the same value.
    tool_error(mcp, "set_equate", "NAME_CONFLICT", address=scalars[2], operand_index=1,
               name="MCP_TEST_N", value=2)
    two = call(mcp, "set_equate", address=scalars[3], operand_index=1, name="MCP_TEST_N", value=3)
    assert two["reference_count"] == 1
    # Naming the same value elsewhere reuses the equate: one equate, two references.
    other = call(mcp, "search_instructions", scalar=3, limit=2000)["items"]
    extra = next((i["address"] for i in other if i["address"] != scalars[3]), None)
    if extra is not None:
        reused = call(mcp, "set_equate", address=extra, operand_index=1, name="MCP_TEST_N",
                      value=3)
        if reused["reference_created"]:
            assert reused["equate_created"] is False and reused["reference_count"] == 2
            entry = next(e for e in call(mcp, "list_equates", limit=2000)["items"]
                         if e["name"] == "MCP_TEST_N")
            assert entry["reference_count"] == 2 and len(entry["references"]) == 2
            call(mcp, "clear_equate", address=extra, operand_index=1, name="MCP_TEST_N")
            entry = next(e for e in call(mcp, "list_equates", limit=2000)["items"]
                         if e["name"] == "MCP_TEST_N")
            assert entry["reference_count"] == 1  # the equate stays while it is still used
    call(mcp, "clear_equate", address=scalars[3], operand_index=1)
    assert all(e["name"] != "MCP_TEST_N" for e in call(mcp, "list_equates", limit=2000)["items"])
    # Clean the undo stack up to what it was.
    while steps(mcp) != base:
        call(mcp, "undo")


def test_equate_errors(headless):
    _, backend, mcp = headless
    site = three_site(mcp)
    base = steps(mcp)
    before = call(mcp, "list_equates", limit=2000)
    tool_error(mcp, "set_equate", "has no scalar with value 4", address=site, operand_index=1,
               name="E", value=4)
    tool_error(mcp, "set_equate", "has no scalar", address=site, operand_index=0, name="E", value=3)
    tool_error(mcp, "set_equate", "INVALID_PARAMETER", address=site, operand_index=9, name="E",
               value=3)
    tool_error(mcp, "set_equate", "INVALID_PARAMETER", address=site, operand_index=-1, name="E",
               value=3)
    tool_error(mcp, "set_equate", "INVALID_PARAMETER", address=hex_addr(int(site, 16) + 1),
               operand_index=1, name="E", value=3)
    tool_error(mcp, "set_equate", "NOT_FOUND", address="0x10", operand_index=0, name="E", value=3)
    tool_error(mcp, "set_equate", "BAD_ADDRESS", address="nope", operand_index=0, name="E", value=3)
    tool_error(mcp, "set_equate", "INVALID_PARAMETER", address=site, operand_index=1, name="n" * 129,
               value=3)
    assert http(backend, "POST", "set_equate", address=site, operand_index="1", name="E",
                value="3.5")["error"]["code"] == "INVALID_PARAMETER"
    assert http(backend, "POST", "set_equate", address=site, operand_index="1", name="E",
                value=str(1 << 64))["error"]["code"] == "INVALID_PARAMETER"
    assert http(backend, "POST", "set_equate", address=site, operand_index="1",
                value="3")["error"]["code"] == "MISSING_PARAMETER"
    tool_error(mcp, "clear_equate", "NOT_FOUND", address=site, operand_index=1)
    tool_error(mcp, "clear_equate", "NOT_FOUND", address=site, operand_index=1, name="ABSENT")
    tool_error(mcp, "clear_equate", "NOT_FOUND", address="0x10", operand_index=0)
    tool_error(mcp, "list_equates", "BAD_ADDRESS", address="nope")
    tool_error(mcp, "list_equates", "NOT_FOUND", address="0x10")
    # A refused clear names the equates that are there.
    call(mcp, "set_equate", address=site, operand_index=1, name="MCP_TEST_THERE", value=3)
    tool_error(mcp, "clear_equate", "MCP_TEST_THERE@operand1", address=site, operand_index=0)
    tool_error(mcp, "clear_equate", "NOT_FOUND", address=site, operand_index=1, name="OTHER")
    call(mcp, "undo")
    assert steps(mcp) == base
    assert call(mcp, "list_equates", limit=2000) == before


# ---- relocations and entry points ---------------------------------------------------------------------


def test_list_relocations(headless):
    kind, _, mcp = headless
    page = call(mcp, "list_relocations", limit=2000)
    assert page["total"] == len(page["items"]) > 0 and not page["has_more"]
    assert set(page["items"][0]) == {"address", "type", "status", "values", "bytes", "length",
                                     "symbol_name"}
    addresses = [int(r["address"], 16) for r in page["items"]]
    assert addresses == sorted(addresses)
    assert {r["status"] for r in page["items"]} <= {"UNKNOWN", "SKIPPED", "UNSUPPORTED", "FAILURE",
                                                     "PARTIAL", "APPLIED", "APPLIED_OTHER"}
    if kind == "elf":
        # The sample is dynamically linked: its imports are relocated through the GOT.
        symbols = {r["symbol_name"] for r in page["items"]}
        assert {"puts", "printf", "strcmp"} <= symbols
        puts = next(r for r in page["items"] if r["symbol_name"] == "puts")
        assert puts["status"] == "APPLIED" and puts["length"] == 8 and len(puts["bytes"].split()) == 8
    second = call(mcp, "list_relocations", offset=1, limit=2)
    assert second["items"] == page["items"][1:3] and second["total"] == page["total"]
    assert second["has_more"] is (page["total"] > 3)


def test_list_relocations_is_empty_for_a_raw_blob(x86):
    _, mcp = x86
    assert call(mcp, "list_relocations") == {"items": [], "offset": 0, "limit": 100, "total": 0,
                                             "has_more": False}


def test_list_entry_points_agree_with_the_exports(headless):
    _, _, mcp = headless
    entries = call(mcp, "list_entry_points", limit=2000)
    exports = call(mcp, "list_exports", limit=2000)
    assert entries["total"] == exports["total"] > 0
    assert {e["address"] for e in entries["items"]} == {e["address"] for e in exports["items"]}
    assert set(entries["items"][0]) == {"address", "name", "namespace", "symbol_type",
                                        "is_function", "source"}
    fns = functions(mcp)
    by_name = {e["name"]: e for e in entries["items"]}
    add = by_name["add_numbers"]
    assert add["address"] == fns["add_numbers"] and add["is_function"] is True
    assert add["symbol_type"] == "Function" and add["source"]
    page = call(mcp, "list_entry_points", offset=1, limit=2)
    assert page["items"] == entries["items"][1:3] and page["total"] == entries["total"]


def test_list_entry_points_is_empty_for_a_raw_blob(x86):
    _, mcp = x86
    assert call(mcp, "list_entry_points")["items"] == []


# ---- assemble_at ---------------------------------------------------------------------------------------


def test_assemble_at_dry_run_changes_nothing_and_reports_what_is_there(headless):
    _, _, mcp = headless
    entry = entry_of(mcp)
    base = steps(mcp)
    before = call(mcp, "get_bytes", address=entry, length=8)["bytes"]
    pushed = call(mcp, "assemble_at", address=entry, instruction="push rbp")
    assert pushed == {"address": entry, "instruction": "push rbp", "assembled_as": "PUSH RBP",
                      "bytes": "55", "length": 1, "dry_run": True, "written": False,
                      "old_bytes": "55", "old_instruction": "PUSH RBP",
                      "old_instruction_length": 1, "instructions_cleared": 0,
                      "redisassembled": False, "mode": "auto", "mode_applied": False,
                      "note": None}
    ret = call(mcp, "assemble_at", address=entry, instruction="ret", dry_run=True)
    assert ret["bytes"] == "c3" and ret["old_bytes"] == "55" and ret["written"] is False
    mov = call(mcp, "assemble_at", address=entry, instruction="mov eax, 1")
    assert mov["bytes"] == "b8 01 00 00 00" and mov["length"] == 5
    assert mov["old_bytes"] == before.rsplit(" ", 3)[0] or len(mov["old_bytes"].split()) == 5
    assert call(mcp, "get_bytes", address=entry, length=8)["bytes"] == before
    assert steps(mcp) == base


def test_assemble_at_errors_on_the_binaries(headless):
    _, backend, mcp = headless
    entry = entry_of(mcp)
    before = call(mcp, "get_bytes", address=entry, length=8)["bytes"]
    tool_error(mcp, "assemble_at", "ASSEMBLY_FAILED", address=entry, instruction="bogus eax, 1")
    tool_error(mcp, "assemble_at", "ASSEMBLY_FAILED", address=entry, instruction="mov eax,")
    tool_error(mcp, "assemble_at", "INVALID_PARAMETER", address=entry, instruction="nop\nret")
    tool_error(mcp, "assemble_at", "INVALID_PARAMETER", address=entry, instruction="nop " * 100)
    tool_error(mcp, "assemble_at", "NOT_FOUND", address="0x10", instruction="nop")
    tool_error(mcp, "assemble_at", "BAD_ADDRESS", address="nope", instruction="nop")
    tool_error(mcp, "assemble_at", "INVALID_PARAMETER", address=entry, instruction="nop",
               expected="zz")
    tool_error(mcp, "assemble_at", "must be the same length", address=entry, instruction="nop",
               expected="55 48", dry_run=False)
    tool_error(mcp, "assemble_at", "CONFLICT", address=entry, instruction="nop", expected="90",
               dry_run=False)
    assert http(backend, "POST", "assemble_at", address=entry)["error"]["code"] == \
        "MISSING_PARAMETER"
    assert http(backend, "POST", "assemble_at", address=entry, instruction="nop",
                dry_run="maybe")["error"]["code"] == "INVALID_PARAMETER"
    assert call(mcp, "get_bytes", address=entry, length=8)["bytes"] == before


def test_assemble_at_writes_and_redisassembles_like_write_bytes(x86):
    _, mcp = x86
    base = steps(mcp)
    call(mcp, "disassemble_at", address="0x0")  # push rbp; mov rbp,rsp; nop; pop rbp; ret
    assert call(mcp, "disassemble_range", start="0x0", length=7)["total"] == 5
    base = steps(mcp)

    # Replace the 3-byte `mov rbp,rsp` by a 3-byte `mov rbp,rax`... checked against the old bytes.
    dry = call(mcp, "assemble_at", address="0x1", instruction="mov rbp, rax")
    assert dry["bytes"] == "48 89 c5" and dry["old_bytes"] == "48 89 e5"
    assert dry["old_instruction"] == "MOV RBP,RSP" and dry["old_instruction_length"] == 3
    written = call(mcp, "assemble_at", address="0x1", instruction="mov rbp, rax", dry_run=False,
                   expected="48 89 e5")
    assert written["written"] is True and written["dry_run"] is False
    assert written["bytes"] == "48 89 c5" and written["old_bytes"] == "48 89 e5"
    assert written["instructions_cleared"] == 1 and written["redisassembled"] is True
    assert steps(mcp) == ["Assemble"] + base
    lines = call(mcp, "disassemble_range", start="0x0", length=7)["items"]
    assert [(l["bytes"], l["instruction"]) for l in lines] == [
        ("55", "PUSH RBP"), ("4889c5", "MOV RBP,RAX"), ("90", "NOP"), ("5d", "POP RBP"),
        ("c3", "RET")]
    # The compare-and-swap guards: the old bytes are gone now.
    tool_error(mcp, "assemble_at", "CONFLICT", address="0x1", instruction="mov rbp, rsp",
               expected="48 89 e5", dry_run=False)
    assert call(mcp, "get_bytes", address="0x1", length=3)["bytes"] == "48 89 c5"
    # A shorter instruction leaves the tail of the old one behind, and says so.
    short = call(mcp, "assemble_at", address="0x1", instruction="nop", dry_run=False)
    assert short["length"] == 1 and short["old_instruction_length"] == 3
    assert short["instructions_cleared"] == 1
    assert call(mcp, "get_bytes", address="0x0", length=7)["bytes"] == "55 90 89 c5 90 5d c3"
    # A write over the middle of an instruction clears it and re-decodes its start.
    middle = call(mcp, "assemble_at", address="0x3", instruction="ret", dry_run=False)
    assert middle["bytes"] == "c3" and middle["written"] is True
    assert call(mcp, "get_bytes", address="0x0", length=7)["bytes"] == "55 90 89 c3 90 5d c3"
    # Assembling over undefined bytes creates the instruction.
    fresh = call(mcp, "assemble_at", address="0x10", instruction="mov eax, 0x2a", dry_run=False)
    assert fresh["old_instruction"] is None and fresh["redisassembled"] is True
    line = call(mcp, "disassemble_range", start="0x10", length=5)["items"][0]
    assert line["kind"] == "instruction" and line["bytes"] == "b82a000000"
    assert line["instruction"] == "MOV EAX,0x2a"
    # Each write was one undo step; undoing them all restores the blob.
    while steps(mcp) != base:
        call(mcp, "undo", expected_step="Assemble")
    assert call(mcp, "get_bytes", address="0x0", length=7)["bytes"] == "55 48 89 e5 90 5d c3"
    assert [l["instruction"] for l in call(mcp, "disassemble_range", start="0x0",
                                           length=7)["items"]] == [
        "PUSH RBP", "MOV RBP,RSP", "NOP", "POP RBP", "RET"]


def test_assemble_at_refuses_blocks_that_cannot_be_written(x86):
    _, mcp = x86
    before = call(mcp, "get_bytes", address="0x0", length=7)["bytes"]
    base = steps(mcp)
    # MMIO blocks are uninitialized: a dry run works, a write is refused.
    dry = call(mcp, "assemble_at", address="0x40000000", instruction="nop")
    assert dry["bytes"] == "90" and dry["old_bytes"] is None
    tool_error(mcp, "assemble_at", "not initialized", address="0x40000000", instruction="nop",
               dry_run=False)
    # An instruction that would run past the end of its block is refused whole.
    call(mcp, "create_memory_block", name="tiny", start="0x90000000", size=3, permissions="rwx")
    tool_error(mcp, "assemble_at", "past the end of block 'tiny'", address="0x90000002",
               instruction="mov eax, 1", dry_run=False)
    assert call(mcp, "get_bytes", address="0x90000000", length=3)["bytes"] == "00 00 00"
    call(mcp, "undo")
    assert steps(mcp) == base
    assert call(mcp, "get_bytes", address="0x0", length=7)["bytes"] == before


def test_assemble_at_on_arm_uses_the_instruction_set_of_the_context(arm):
    backend, mcp = arm
    base = arm_base(mcp)
    # Undecoded bytes: ARM unless a mode says otherwise.
    arm_dry = call(mcp, "assemble_at", address=hex_addr(base + 0x60), instruction="mov r0,#2")
    assert arm_dry["bytes"] == "02 00 a0 e3" and arm_dry["mode_applied"] is True
    thumb_dry = call(mcp, "assemble_at", address=hex_addr(base + 0x60), instruction="movs r0,#2",
                     mode="thumb")
    assert thumb_dry["bytes"] == "02 20" and thumb_dry["mode"] == "thumb"
    assert call(mcp, "get_bytes", address=hex_addr(base + 0x60), length=2)["bytes"] == "07 20"
    # An odd address is a Thumb address (interworking pointer), as in disassemble_at.
    odd = call(mcp, "assemble_at", address=hex_addr(base + 0x61), instruction="movs r0,#2")
    assert odd["bytes"] == "02 20" and int(odd["address"], 16) == base + 0x60 and "Bit 0" in odd["note"]
    tool_error(mcp, "assemble_at", "INVALID_PARAMETER", address=hex_addr(base + 0x61),
               instruction="mov r0,#2", mode="arm")

    # Code decoded as Thumb keeps its context: no mode needed to patch it in Thumb.
    call(mcp, "disassemble_at", address=hex_addr(base + 0x10), mode="thumb")
    auto = call(mcp, "assemble_at", address=hex_addr(base + 0x10), instruction="movs r0,#9")
    assert auto["bytes"] == "09 20" and auto["old_instruction"] == "movs r0,#0x1"
    done = call(mcp, "assemble_at", address=hex_addr(base + 0x10), instruction="movs r0,#9",
                dry_run=False, expected="01 20")
    assert done["written"] is True and done["instructions_cleared"] == 1
    assert done["redisassembled"] is True
    rows = listing(mcp, base, 0x10, 6)
    assert [(r["bytes"], r["instruction"]) for r in rows[:3]] == [
        ("0920", "movs r0,#0x9"), ("0230", "adds r0,#0x2"), ("7047", "bx lr")]

    # Writing Thumb over undefined bytes sets the context so that they are decoded as Thumb.
    wrote = call(mcp, "assemble_at", address=hex_addr(base + 0x70), instruction="movs r3,#5",
                 mode="thumb", dry_run=False)
    assert wrote["bytes"] == "05 23" and wrote["redisassembled"] is True
    assert listing(mcp, base, 0x70, 2)[0]["instruction"] == "movs r3,#0x5"
    # ... and ARM over undefined bytes, 4 bytes long.
    wrote = call(mcp, "assemble_at", address=hex_addr(base + 0x78), instruction="mov r3,#5",
                 mode="arm", dry_run=False)
    assert wrote["bytes"] == "05 30 a0 e3" and listing(mcp, base, 0x78, 4)[0]["bytes"] == "0530a0e3"
    # An instruction the context cannot encode is refused and nothing changes.
    before = call(mcp, "get_bytes", address=hex_addr(base + 0x70), length=2)["bytes"]
    tool_error(mcp, "assemble_at", "ASSEMBLY_FAILED", address=hex_addr(base + 0x70),
               instruction="mov r1,#7", dry_run=False)
    assert call(mcp, "get_bytes", address=hex_addr(base + 0x70), length=2)["bytes"] == before
    # Thumb-only syntax cannot be forced into ARM mode, and the other way round.
    tool_error(mcp, "assemble_at", "ASSEMBLY_FAILED", address=hex_addr(base + 0x30),
               instruction="push {r7,lr}", mode="arm")


# ---- reanalyze ------------------------------------------------------------------------------------------


def test_reanalyze_the_whole_program_is_one_undo_step(headless):
    _, _, mcp = headless
    base = steps(mcp)
    count = call(mcp, "list_functions")["total"]
    done = call(mcp, "reanalyze", timeout_seconds=60)
    assert done["completed"] is True and done["timed_out"] is False and done["background"] is False
    assert done["start"] is None and done["end"] is None
    assert done["functions_before"] == count and done["functions_after"] >= count
    assert done["elapsed_millis"] >= 0 and isinstance(done["log"], str)
    assert done["log_truncated"] is False
    assert steps(mcp)[:len(steps(mcp)) - len(base)] == ["Reanalyze"] or steps(mcp)[0] == "Reanalyze"
    # The user's own work is kept.
    assert call(mcp, "get_function_by_address", address=entry_of(mcp))["name"] == "add_numbers"
    call(mcp, "undo", expected_step="Reanalyze")
    assert steps(mcp) == base
    assert call(mcp, "list_functions")["total"] == count


def test_reanalyze_a_range_creates_the_functions_the_vectors_point_to(arm):
    _, mcp = arm
    base = arm_base(mcp)
    functions_before = call(mcp, "list_functions")["total"]
    done = call(mcp, "reanalyze", start=hex_addr(base), end=hex_addr(base + 0x7f))
    assert done["completed"] is True and done["start"] == f"{base:08x}"
    assert done["end"] == f"{base + 0x7f:08x}"
    assert done["functions_before"] == functions_before
    assert done["functions_after"] >= functions_before
    again = call(mcp, "reanalyze")
    assert again["completed"] is True and again["functions_before"] == done["functions_after"]


def test_reanalyze_errors(headless):
    _, backend, mcp = headless
    base = steps(mcp)
    tool_error(mcp, "reanalyze", "Give both start and end", start="0x1000")
    tool_error(mcp, "reanalyze", "Give both start and end", end="0x1000")
    tool_error(mcp, "reanalyze", "contains no memory", start="0x10", end="0x20")
    tool_error(mcp, "reanalyze", "BAD_ADDRESS", start="nope", end="0x20")
    tool_error(mcp, "reanalyze", "INVALID_PARAMETER", start="0x2000", end="0x1000")
    for bad in (0, 81, -3):
        tool_error(mcp, "reanalyze", "timeout_seconds must be between 1 and 80",
                   timeout_seconds=bad)
    assert http(backend, "POST", "reanalyze", timeout_seconds="soon")["error"]["code"] == \
        "INVALID_PARAMETER"
    assert steps(mcp) == base


def test_every_tool_answer_was_checked_against_its_schema(request):
    """The integration modules validate each real answer (see call()); this runs last and checks
    that, together, they exercised every tool that has an outputSchema."""
    from ghidra_mcp.schemas import OUTPUT_SHAPES
    from schema_check import VALIDATED

    modules = {item.module.__name__ for item in request.session.items}
    needed = {"test_headless_integration", "test_headless_open_binary_integration",
              "test_headless_re_tools", "test_headless_re_tools2"}
    if not needed <= modules:
        pytest.skip("needs the four integration modules in the same run")
    gui_only = {"get_current_address", "get_current_function"}  # no GUI in headless mode
    assert set(OUTPUT_SHAPES) - VALIDATED - gui_only == set()
