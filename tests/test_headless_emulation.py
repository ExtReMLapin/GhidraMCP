"""End-to-end tests of emulate_function against a real headless Ghidra.

Skipped unless GHIDRA_INSTALL_DIR is set (same rules as the other headless tests). Small raw blobs
are built here and imported without auto-analysis: an x86-64 one (XOR decryption, checksum, internal
call, failure cases) and an ARM one (Thumb and ARM code). The real ELF and PE fixtures check calls
between functions, imports (external calls) and skip_calls.
"""

import struct

import pytest

# Fixtures and helpers shared with the other headless tests (not the tests themselves).
from test_headless_integration import (  # noqa: F401
    BINARIES,
    GHIDRA,
    JAR,
    call,
    functions,
    headless,
    hex_addr,
    tool_error,
)
from test_headless_re_tools import http, raw_session

pytestmark = [
    pytest.mark.ghidra,
    pytest.mark.skipif(not GHIDRA, reason="GHIDRA_INSTALL_DIR not set"),
    pytest.mark.skipif(not JAR.is_file(), reason=f"extension jar not built: {JAR}"),
]

# ---- x86-64 blob -------------------------------------------------------------------------------

X86 = bytearray(0x100)
# 0x00 xor_buf(rdi=buf, rsi=len, dl=key): XOR every byte in place.
X86[0x00:0x10] = bytes.fromhex("4885f6" "740a" "3017" "48ffc7" "48ffce" "75f6" "c3")
# 0x20 checksum(rdi=buf, rsi=len) -> eax: sum = (sum << 1) ^ byte, 32 bits.
X86[0x20:0x37] = bytes.fromhex("31c0" "4885f6" "740f" "01c0" "0fb60f" "31c8" "48ffc7" "48ffce"
                               "75f1" "c3")
# 0x40 checksum_plus_one(rdi, rsi): calls checksum (internal call) then adds 1.
X86[0x40:0x51] = bytes.fromhex("4883ec08" "e8d7ffffff" "83c001" "4883c408" "c3")
# 0x60 spin: jmp $ (never returns).
X86[0x60:0x62] = bytes.fromhex("ebfe")
# 0x70 read_ptr(rdi): mov rax,[rdi]; ret.      0x80 write_ptr(rdi): mov [rdi],al; ret.
X86[0x70:0x74] = bytes.fromhex("488b07" "c3")
X86[0x80:0x83] = bytes.fromhex("8807" "c3")
# 0x90 call_rax: call rax; ret.     0xa0 do_syscall: syscall; ret.     0xb0: invalid in 64-bit mode.
X86[0x90:0x93] = bytes.fromhex("ffd0" "c3")
X86[0xA0:0xA3] = bytes.fromhex("0f05" "c3")
X86[0xB0:0xB2] = bytes.fromhex("06" "c3")
# 0xc0 read_global: mov eax,[rip+0x2a] (the dword at 0xf0); ret.
X86[0xC0:0xC7] = bytes.fromhex("8b052a000000" "c3")
X86[0xF0:0xF4] = bytes.fromhex("44332211")
X86 = bytes(X86)

PLAIN = b"Hello, emulator!"
KEY = 0x5A
ENCRYPTED = bytes(b ^ KEY for b in PLAIN)


def checksum32(data: bytes) -> int:
    total = 0
    for b in data:
        total = ((total << 1) ^ b) & 0xFFFFFFFF
    return total


@pytest.fixture(scope="module")
def x86(tmp_path_factory):
    session, backend, mcp = raw_session(tmp_path_factory, "x86emu", X86, "x86:LE:64:default")
    try:
        yield backend, mcp
    finally:
        session.close()


def base_of(mcp, size: int) -> int:
    blocks = call(mcp, "list_segments")["items"]
    assert len(blocks) == 1 and blocks[0]["size"] == size
    return int(blocks[0]["start"], 16)


def program_bytes(mcp, base: int, size: int) -> str:
    return call(mcp, "get_bytes", address=hex_addr(base), length=size)["bytes"].replace(" ", "")


def emulate(mcp, base: int, offset: int, **args) -> dict:
    return call(mcp, "emulate_function", address=hex_addr(base + offset), **args)


def reg(result: dict, name: str) -> int:
    return int(result["registers"][name], 16)


def test_xor_decrypts_a_buffer_and_reports_exact_values(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    before = program_bytes(mcp, base, len(X86))
    assert before == X86.hex()
    buf = base + 0x10000
    result = emulate(
        mcp, base, 0x00,
        registers={"RDI": hex_addr(buf), "RSI": len(PLAIN), "dl": KEY},
        memory=[{"address": hex_addr(buf), "bytes": ENCRYPTED.hex()}],
        read_memory=[{"address": hex_addr(buf), "length": len(PLAIN)}],
        read_registers=["rdi", "RSI", "RIP"],
    )
    assert result["stop_reason"] == "returned" and result["returned"] is True
    # test+jz, 16 loop turns of 4 instructions, ret.
    assert result["steps"] == 2 + 16 * 4 + 1
    (memory,) = result["memory"]
    assert bytes.fromhex(memory["bytes"]) == PLAIN
    assert memory["ascii"] == PLAIN.decode() and memory["error"] is None
    assert reg(result, "RDI") == buf + len(PLAIN)
    assert reg(result, "RSI") == 0
    assert reg(result, "RIP") == int(result["return_address"], 16) == reg(result, "RIP")
    assert result["final_pc"] == result["return_address"]
    assert result["mode"] is None
    # Nothing in the program changed, and a second call starts from a fresh state.
    assert program_bytes(mcp, base, len(X86)) == before
    again = emulate(mcp, base, 0x00,
                    registers={"RDI": hex_addr(buf), "RSI": 4, "DL": 0},
                    read_memory=[{"address": hex_addr(buf), "length": 4}])
    assert again["stop_reason"] == "unmapped_read" and int(again["stop_address"], 16) == buf
    assert again["memory"][0]["bytes"] is None and "Unmapped" in again["memory"][0]["error"]


def test_buffer_can_shadow_program_bytes_without_changing_the_program(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    result = emulate(mcp, base, 0xC0, read_registers=["EAX"],
                     memory=[{"address": hex_addr(base + 0xF0), "bytes": "78563412"}])
    assert reg(result, "EAX") == 0x12345678
    # Without the buffer the dword comes from the program, loaded lazily.
    result = emulate(mcp, base, 0xC0, read_registers=["EAX"],
                     read_memory=[{"address": hex_addr(base + 0xF0), "length": 4}])
    assert result["stop_reason"] == "returned" and reg(result, "EAX") == 0x11223344
    assert result["memory"][0]["bytes"] == "44332211"
    assert program_bytes(mcp, base, 0x100)[0xF0 * 2:0xF4 * 2] == "44332211"


def test_checksum_loop_matches_python(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    data = bytes(range(1, 60)) + b"GhidraMCP"
    buf = base + 0x20000
    result = emulate(mcp, base, 0x20, registers={"rdi": hex_addr(buf), "rsi": len(data)},
                     memory=[{"address": hex_addr(buf), "bytes": data.hex()}],
                     read_registers=["EAX"])
    assert result["stop_reason"] == "returned"
    assert reg(result, "EAX") == checksum32(data)
    # xor, test, jz, then 6 instructions per byte (add, movzx, xor, inc, dec, jnz), ret.
    assert result["steps"] == 3 + len(data) * 6 + 1
    empty = emulate(mcp, base, 0x20, registers={"rdi": hex_addr(buf), "rsi": 0},
                    read_registers=["EAX"])
    assert reg(empty, "EAX") == 0 and empty["steps"] == 4


def test_internal_call_runs_the_callee_and_continues(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    data = b"internal call"
    buf = base + 0x20000
    result = emulate(mcp, base, 0x40, registers={"rdi": hex_addr(buf), "rsi": len(data)},
                     memory=[{"address": hex_addr(buf), "bytes": data.hex()}],
                     read_registers=["EAX", "RSP"], trace=True)
    assert result["stop_reason"] == "returned"
    assert reg(result, "EAX") == checksum32(data) + 1
    trace = [int(a, 16) for a in result["trace"]]
    assert len(trace) == result["steps"] and result["trace_truncated"] is False
    assert trace[0] == base + 0x40 and base + 0x20 in trace
    assert trace[-1] == base + 0x50  # the final ret
    stack = result["stack"]
    assert int(stack["start"], 16) <= int(stack["initial_sp"], 16) <= int(stack["end"], 16)
    # The stack pointer is back where it was, once the return address is popped.
    assert reg(result, "RSP") == int(stack["initial_sp"], 16) + 8


def test_max_steps_stops_an_infinite_loop(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    result = emulate(mcp, base, 0x60, max_steps=1000)
    assert result["stop_reason"] == "max_steps" and result["steps"] == 1000
    assert result["returned"] is False
    assert int(result["final_pc"], 16) == base + 0x60


def test_hard_timeout_stops_a_long_run(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    result = emulate(mcp, base, 0x60, max_steps=5_000_000, timeout_seconds=1)
    assert result["stop_reason"] == "timeout"
    assert 0 < result["steps"] < 5_000_000
    assert result["elapsed_ms"] < 5000


def test_stop_at_and_end_stop_before_running_the_instruction(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    buf = base + 0x20000
    args = {"registers": {"rdi": hex_addr(buf), "rsi": 3},
            "memory": [{"address": hex_addr(buf), "bytes": "010203"}]}
    stopped = emulate(mcp, base, 0x20, stop_at=[hex_addr(base + 0x2E)], **args)
    assert stopped["stop_reason"] == "stop_at"
    assert int(stopped["final_pc"], 16) == base + 0x2E
    assert stopped["steps"] == 6  # xor, test, jz (not taken), add, movzx, xor
    ended = emulate(mcp, base, 0x20, end=hex_addr(base + 0x36), read_registers=["EAX"], **args)
    assert ended["stop_reason"] == "stop_at" and int(ended["final_pc"], 16) == base + 0x36
    assert reg(ended, "EAX") == checksum32(b"\x01\x02\x03")


def test_unmapped_memory_access_stops_with_the_address(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    bad = 0x1234_5000
    read = emulate(mcp, base, 0x70, registers={"rdi": hex_addr(bad)})
    assert read["stop_reason"] == "unmapped_read"
    assert int(read["stop_address"], 16) == bad and read["returned"] is False
    assert int(read["final_pc"], 16) == base + 0x70
    write = emulate(mcp, base, 0x80, registers={"rdi": hex_addr(bad), "rax": 1})
    assert write["stop_reason"] == "unmapped_write" and int(write["stop_address"], 16) == bad
    # A read that starts in a buffer and runs past its end is unmapped too.
    edge = emulate(mcp, base, 0x70, registers={"rdi": hex_addr(bad)},
                   memory=[{"address": hex_addr(bad - 4), "bytes": "00000000"}])
    assert edge["stop_reason"] == "unmapped_read" and int(edge["stop_address"], 16) == bad
    ok = emulate(mcp, base, 0x70, registers={"rdi": hex_addr(bad)}, read_registers=["RAX"],
                 memory=[{"address": hex_addr(bad), "bytes": "efcdab8967452301"}])
    assert ok["stop_reason"] == "returned" and reg(ok, "RAX") == 0x0123456789ABCDEF


def test_calling_into_unmapped_code_stops(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    result = emulate(mcp, base, 0x90, registers={"rax": "0x7000000"})
    assert result["stop_reason"] == "unmapped_pc"
    assert int(result["stop_address"], 16) == 0x7000000 == int(result["final_pc"], 16)
    assert result["steps"] == 1


def test_syscall_and_invalid_instruction_are_reported(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    syscall = emulate(mcp, base, 0xA0)
    assert syscall["stop_reason"] == "interrupt" and int(syscall["final_pc"], 16) == base + 0xA0
    invalid = emulate(mcp, base, 0xB0)
    assert invalid["stop_reason"] == "invalid_instruction"
    assert invalid["steps"] == 0 and int(invalid["final_pc"], 16) == base + 0xB0


def test_parameter_errors_come_from_the_backend_too(x86):
    backend, mcp = x86
    base = base_of(mcp, len(X86))
    address = hex_addr(base)

    def code(**params):
        reply = http(backend, "POST", "emulate_function", address=address, **params)
        assert reply["success"] is False, params
        return reply["error"]["code"]

    assert code(max_steps="0") == "INVALID_PARAMETER"
    assert code(max_steps="5000001") == "INVALID_PARAMETER"
    assert code(stack_size="16") == "INVALID_PARAMETER"
    assert code(stack_size=str((1 << 20) + 1)) == "INVALID_PARAMETER"
    assert code(timeout_seconds="0") == "INVALID_PARAMETER"
    assert code(registers='{"nosuchreg": "1"}') == "INVALID_PARAMETER"
    assert code(registers='{"RIP": "1"}') == "INVALID_PARAMETER"
    assert code(registers='{"RAX": "0x1ffffffffffffffff"}') == "INVALID_PARAMETER"
    assert code(registers='{"RAX": "banana"}') == "INVALID_PARAMETER"
    assert code(memory='[{"address": "0x1000", "bytes": "xyz"}]') == "INVALID_PARAMETER"
    assert code(memory='[{"address": "0x1000"}]') == "INVALID_PARAMETER"
    huge = "00" * (600 * 1024)
    assert code(memory=f'[{{"address": "0x100000", "bytes": "{huge}"}},'
                       f'{{"address": "0x200000", "bytes": "{huge}"}}]') == "INVALID_PARAMETER"
    assert code(memory='[{"address": "0x1000", "bytes": "00"}, '
                       '{"address": "0x1000", "bytes": "00"}]') == "INVALID_PARAMETER"
    assert code(read_memory='[{"address": "0x1000", "length": 0}]') == "INVALID_PARAMETER"
    assert code(read_memory='[{"address": "0x1000", "length": 65537}]') == "INVALID_PARAMETER"
    assert code(read_registers='["nosuchreg"]') == "INVALID_PARAMETER"
    assert code(stop_at='["zzz"]') == "BAD_ADDRESS"
    assert code(mode="sideways") == "INVALID_PARAMETER"
    assert code(trace="maybe") == "INVALID_PARAMETER"
    # An address with no executable memory behind it.
    reply = http(backend, "POST", "emulate_function", address="0x9000000")
    assert reply["error"]["code"] == "INVALID_PARAMETER"
    assert http(backend, "POST", "emulate_function")["error"]["code"] == "MISSING_PARAMETER"
    assert http(backend, "GET", "emulate_function", address=address)["error"]["code"] == (
        "METHOD_NOT_ALLOWED")


def test_unmapped_read_range_is_reported_not_an_error(x86):
    _, mcp = x86
    base = base_of(mcp, len(X86))
    result = emulate(mcp, base, 0xC0, read_memory=[
        {"address": hex_addr(base + 0xF0), "length": 4},
        {"address": hex_addr(0x5555_0000), "length": 8}])
    first, second = result["memory"]
    assert first["error"] is None and second["bytes"] is None
    assert "Unmapped" in second["error"]


# ---- ARM / Thumb blob --------------------------------------------------------------------------


def thumb_bl(source: int, target: int) -> bytes:
    """A Thumb-2 BL at `source` to `target` (both even)."""
    offset = target - (source + 4)
    s = (offset >> 24) & 1
    i1, i2 = (offset >> 23) & 1, (offset >> 22) & 1
    j1, j2 = (~(i1 ^ s)) & 1, (~(i2 ^ s)) & 1
    first = 0xF000 | (s << 10) | ((offset >> 12) & 0x3FF)
    second = 0xD000 | (j1 << 13) | (j2 << 11) | ((offset >> 1) & 0x7FF)
    return struct.pack("<HH", first, second)


ARM = bytearray(0x100)
# 0x00 thumb_xor(r0=buf, r1=len, r2=key): cbz r1,end; loop: ldrb r3,[r0]; eors r3,r2; strb;
#      adds r0,#1; subs r1,#1; bne loop; end: bx lr
ARM[0x00:0x10] = bytes.fromhex("29b1" "0378" "5340" "0370" "0130" "0139" "f9d1" "7047")
# 0x20 thumb_checksum(r0=buf, r1=len) -> r0: sum = (sum << 1) ^ byte
ARM[0x20:0x34] = bytes.fromhex("0023" "29b1" "5b00" "0278" "5340" "0130" "0139" "f9d1" "1846"
                               "7047")
# 0x50 thumb_checksum_plus_one: push {lr}; bl 0x20; adds r0,#1; pop {pc}
ARM[0x50:0x54] = bytes.fromhex("00b5") + b"\x00\x00"
ARM[0x52:0x56] = thumb_bl(0x52, 0x20)
ARM[0x56:0x5A] = bytes.fromhex("0130" "00bd")
# 0x60 thumb_spin: b . (infinite loop)
ARM[0x60:0x62] = bytes.fromhex("fee7")
# 0x70 thumb_load(r0=ptr): ldr r0,[r0]; bx lr
ARM[0x70:0x74] = bytes.fromhex("0068" "7047")
# 0x80 arm_add: add r0,r0,r1 ; bx lr   (ARM mode)
ARM[0x80:0x88] = bytes.fromhex("010080e0" "1eff2fe1")
# 0x90 thumb_ret_via_pop: push {r4,lr}; movs r4,#9; mov r0,r4; pop {r4,pc}
ARM[0x90:0x98] = bytes.fromhex("10b5" "0924" "2046" "10bd")
ARM = bytes(ARM)


@pytest.fixture(scope="module")
def arm(tmp_path_factory):
    session, backend, mcp = raw_session(tmp_path_factory, "armemu", ARM, "ARM:LE:32:v7")
    try:
        yield backend, mcp
    finally:
        session.close()


def test_thumb_xor_decrypts_through_lr(arm):
    _, mcp = arm
    base = base_of(mcp, len(ARM))
    before = program_bytes(mcp, base, len(ARM))
    buf = base + 0x10000
    result = emulate(
        mcp, base, 0x00, mode="thumb",
        registers={"r0": hex_addr(buf), "r1": len(PLAIN), "r2": KEY},
        memory=[{"address": hex_addr(buf), "bytes": ENCRYPTED.hex()}],
        read_memory=[{"address": hex_addr(buf), "length": len(PLAIN)}],
        read_registers=["r0", "r1", "lr", "pc"],
    )
    assert result["stop_reason"] == "returned" and result["mode"] == "thumb"
    assert bytes.fromhex(result["memory"][0]["bytes"]) == PLAIN
    assert result["steps"] == 1 + 6 * len(PLAIN) + 1
    assert reg(result, "r0") == buf + len(PLAIN) and reg(result, "r1") == 0
    # LR holds the sentinel with the Thumb bit; the pc is the sentinel itself.
    assert reg(result, "lr") == int(result["return_address"], 16) | 1
    assert reg(result, "pc") == int(result["return_address"], 16)
    assert program_bytes(mcp, base, len(ARM)) == before


def test_thumb_address_with_bit0_and_auto_mode(arm):
    _, mcp = arm
    base = base_of(mcp, len(ARM))
    data = b"thumb checksum"
    buf = base + 0x10000
    args = {"registers": {"r0": hex_addr(buf), "r1": len(data)}, "read_registers": ["r0"],
            "memory": [{"address": hex_addr(buf), "bytes": data.hex()}]}
    plain = emulate(mcp, base, 0x20, mode="thumb", **args)
    assert plain["stop_reason"] == "returned" and reg(plain, "r0") == checksum32(data)
    odd = call(mcp, "emulate_function", address=hex_addr(base + 0x21), **args)
    assert odd["mode"] == "thumb" and odd["entry"] == plain["entry"]
    assert reg(odd, "r0") == checksum32(data)
    assert any("Bit 0" in note for note in odd["notes"])
    tool_error(mcp, "emulate_function", "INVALID_PARAMETER", address=hex_addr(base + 0x21),
               mode="arm")


def test_thumb_internal_bl_call_and_pop_pc_return(arm):
    _, mcp = arm
    base = base_of(mcp, len(ARM))
    data = b"bl"
    buf = base + 0x10000
    result = emulate(mcp, base, 0x50, mode="thumb", trace=True, read_registers=["r0"],
                     registers={"r0": hex_addr(buf), "r1": len(data)},
                     memory=[{"address": hex_addr(buf), "bytes": data.hex()}])
    assert result["stop_reason"] == "returned"
    assert reg(result, "r0") == checksum32(data) + 1
    trace = [int(a, 16) for a in result["trace"]]
    assert trace[0] == base + 0x50 and base + 0x20 in trace and trace[-1] == base + 0x58
    via_pop = emulate(mcp, base, 0x90, mode="thumb", read_registers=["r0"])
    assert via_pop["stop_reason"] == "returned" and reg(via_pop, "r0") == 9


def test_arm_mode_function(arm):
    _, mcp = arm
    base = base_of(mcp, len(ARM))
    result = emulate(mcp, base, 0x80, mode="arm", registers={"r0": 30, "r1": 12},
                     read_registers=["r0"])
    assert result["stop_reason"] == "returned" and result["mode"] == "arm"
    assert reg(result, "r0") == 42 and result["steps"] == 2
    # Auto on a plain even address keeps the program's context: ARM here.
    auto = emulate(mcp, base, 0x80, registers={"r0": 1, "r1": 2}, read_registers=["r0"])
    assert reg(auto, "r0") == 3 and auto["mode"] == "arm"


def test_arm_limits_and_failures(arm):
    _, mcp = arm
    base = base_of(mcp, len(ARM))
    spin = emulate(mcp, base, 0x60, mode="thumb", max_steps=250)
    assert spin["stop_reason"] == "max_steps" and spin["steps"] == 250
    unmapped = emulate(mcp, base, 0x70, mode="thumb", registers={"r0": "0x40000000"})
    assert unmapped["stop_reason"] == "unmapped_read"
    assert int(unmapped["stop_address"], 16) == 0x40000000
    # PC and the context register are not set through `registers`.
    tool_error(mcp, "emulate_function", "INVALID_PARAMETER", address=hex_addr(base),
               mode="thumb", registers={"pc": 0})
    tool_error(mcp, "emulate_function", "INVALID_PARAMETER", address=hex_addr(base),
               mode="thumb", registers={"TMode": 0})


# ---- Compiled x86-64 fixtures (ELF and PE) ---------------------------------------------------------

MAGIC = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xCA, 0xFE])


def abi(kind: str) -> tuple[str, str]:
    """The first two argument registers: System V for the ELF, Windows for the PE."""
    return ("RDI", "RSI") if kind == "elf" else ("RCX", "RDX")


def kind_of(mcp) -> str:
    return "elf" if call(mcp, "get_program_info")["executable_format"].startswith("Executable and Linking") else "pe"


def test_compiled_checksum_matches_the_c_code(headless):
    _, _, mcp = headless
    first, second = abi(kind_of(mcp))
    buf = 0x7000_0000
    result = call(mcp, "emulate_function", address=functions(mcp)["checksum"],
                  registers={first: hex_addr(buf), second: len(MAGIC)},
                  memory=[{"address": hex_addr(buf), "bytes": MAGIC.hex()}],
                  read_registers=["EAX"])
    assert result["stop_reason"] == "returned"
    assert reg(result, "EAX") == checksum32(MAGIC)


def test_compiled_internal_calls_and_indirect_call(headless):
    _, _, mcp = headless
    first, second = abi(kind_of(mcp))
    fns = functions(mcp)
    result = call(mcp, "emulate_function", address=fns["compute"], trace=True,
                  registers={first: 5, second: hex_addr(int(fns["add_numbers"], 16))}, read_registers=["EAX"])
    assert result["stop_reason"] == "returned"
    # total = add(5, 3) = 8; total = mul(8, 2) = 16; return op(16, 5) with op = add_numbers.
    assert reg(result, "EAX") == 21
    trace = {int(a, 16) for a in result["trace"]}
    assert int(fns["add_numbers"], 16) in trace and int(fns["mul_numbers"], 16) in trace


def test_compiled_program_is_not_modified_by_emulation(headless):
    _, _, mcp = headless
    first, second = abi(kind_of(mcp))
    block = next(s for s in call(mcp, "list_segments")["items"] if s["name"] == ".text")
    before = call(mcp, "get_bytes", address=block["start"], length=256)["bytes"]
    call(mcp, "emulate_function", address=functions(mcp)["add_numbers"],
         registers={first: 1, second: 2})
    assert call(mcp, "get_bytes", address=block["start"], length=256)["bytes"] == before


def test_external_call_stops_and_skip_calls_continues(headless):
    _, _, mcp = headless
    if kind_of(mcp) != "elf":
        pytest.skip("main is only named in the ELF fixture")
    main = functions(mcp)["main"]
    stopped = call(mcp, "emulate_function", address=main, registers={"RDI": 1, "RSI": 0})
    assert stopped["stop_reason"] == "external_call"
    assert "printf" in stopped["external_function"]
    assert stopped["returned"] is False
    skipped = call(mcp, "emulate_function", address=main, registers={"RDI": 1, "RSI": 0},
                   skip_calls=True, call_return_value=3, read_registers=["EAX"])
    assert skipped["stop_reason"] == "returned"
    assert skipped["skipped_call_count"] == 1
    assert "printf" in skipped["skipped_calls"][0]["function"]
    # main returns 0 after the (skipped) printf.
    assert reg(skipped, "EAX") == 0


def test_calls_through_the_import_table_are_external_calls(headless):
    """In the PE the CRT functions are imports reached through the IAT (call [slot])."""
    _, _, mcp = headless
    if kind_of(mcp) != "pe":
        pytest.skip("imports are called through the IAT in the PE fixture")
    stops = 0
    for name, address in list(functions(mcp).items())[:60]:
        result = call(mcp, "emulate_function", address=address, max_steps=300, timeout_seconds=5)
        if result["stop_reason"] != "external_call":
            continue
        stops += 1
        assert result["external_function"].upper().count(".DLL::") == 1
        assert result["returned"] is False and result["stop_address"] == result["final_pc"]
        skipped = call(mcp, "emulate_function", address=address, max_steps=300,
                       timeout_seconds=5, skip_calls=True)
        if skipped["skipped_call_count"]:  # a call (a tail jump to an import cannot be skipped)
            assert skipped["skipped_calls"][0]["function"] == result["external_function"]
            assert skipped["steps"] > result["steps"]
            return
    assert stops, "no function of the PE fixture reaches an import within 300 steps"
    pytest.fail("no skippable call to an import found")
