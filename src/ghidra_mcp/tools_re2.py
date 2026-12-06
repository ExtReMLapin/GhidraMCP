"""Second batch of reverse-engineering tools: undo/redo, memory map, instruction search, p-code,
bookmarks, equates, relocations, entry points, assembler and re-analysis.

They are registered by server.create_server through register_read_tools (before the --read-only
cut-off) and register_write_tools (after it), with the `get`/`post` helpers and the read/write
decorators of that function. Keeping them here keeps server.py small.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from mcp.server.fastmcp.exceptions import ToolError

Result = dict[str, Any]

PcodeLevel = Literal["raw", "high"]
AssemblyMode = Literal["thumb", "arm", "auto"]

# (destructive, idempotent) of the write tools of this batch; merged into server.WRITE_HINTS.
WRITE_HINTS: dict[str, tuple[bool, bool]] = {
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

# Read tools of this batch whose output can be large (merged into server.LARGE_OUTPUT_TOOLS).
LARGE_OUTPUT_TOOLS = {"search_instructions", "get_pcode", "list_relocations", "list_bookmarks"}

_HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2})+")


def _check_hex(value: str, name: str) -> None:
    tokens = value.split()
    if not tokens:
        raise ToolError(f"[INVALID_PARAMETER] {name} is empty")
    for token in tokens:
        if not _HEX_TOKEN.fullmatch(token):
            raise ToolError(f"[INVALID_PARAMETER] {name} must be hex bytes such as 48 8b (got '{token}')")


def register_read_tools(read_tool, get) -> None:
    @read_tool
    def undo_status() -> Result:
        """Show the undo/redo stack of the open program: can_undo / can_redo, the name of the next
        step to undo and to redo, and the step names (most recent first, up to 50). Each MCP
        write is one step named after its operation, e.g. "Rename function" or "Write bytes".
        In the Ghidra GUI this stack is shared with the user's own edits (Edit menu): look
        before you undo. In a headless session the analysis run by open_binary is itself a step
        ("Analyze"), at the bottom of the stack."""
        return get("undo_status")

    @read_tool
    def search_instructions(
        mnemonic: str | None = None,
        operand_regex: str | None = None,
        scalar: int | None = None,
        start: str | None = None,
        end: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """Find decoded instructions by mnemonic, operands and constants; give at least one of
        mnemonic, operand_regex and scalar (all given filters must match). `mnemonic` is
        compared case-insensitively with the whole mnemonic, with * and ? as wildcards ("call",
        "j*", "ldr?"). `operand_regex` is a case-insensitive Java regular expression searched in
        the operands as Ghidra prints them, joined by commas ("RAX,qword ptr [RBP + -0x8]";
        at most 256 characters). `scalar` keeps instructions with an operand constant of that
        value (a negative number is read as signed, a positive one as signed or unsigned).
        start/end (inclusive hex addresses, both optional) restrict the range. Only instructions
        that already exist are searched: undefined bytes are not (use disassemble_at first).
        Returns address, mnemonic, instruction text, bytes and the containing function.
        Paginated with offset/limit; the search stops after 10000 matches, 5 million
        instructions or 20 seconds and then sets `truncated` and `stopped_by` (`total` is only a
        lower bound: narrow the range)."""
        if not mnemonic and not operand_regex and scalar is None:
            raise ToolError(
                "[INVALID_PARAMETER] give at least one of mnemonic, operand_regex and scalar"
            )
        return get(
            "search_instructions",
            mnemonic=mnemonic,
            operand_regex=operand_regex,
            scalar=scalar,
            start=start,
            end=end,
            offset=offset,
            limit=limit,
        )

    @read_tool
    def get_pcode(address: str, level: PcodeLevel = "raw") -> Result:
        """Get Ghidra's p-code, the intermediate language that the decompiler works on and the
        emulator runs. level "raw" (default): the p-code of the instruction that starts at
        `address` (it must exist: NOT_FOUND otherwise), exactly its semantics before any
        analysis; returns the instruction text and `ops`. level "high": the p-code of the whole
        function at or containing `address` after decompilation (runs the decompiler),
        grouped in basic blocks (`blocks`: index, start/stop address, predecessor and
        successor block indexes, `ops`) with SSA merges (MULTIEQUAL, INDIRECT) and no dead
        code; at most 5000 operations (`truncated`). Each operation has the address it
        comes from, its opcode (COPY, INT_ADD, LOAD, CBRANCH...), its output and its inputs.
        Varnodes read "RAX:8" (register, size in bytes), "const:0x1:4", "unique:0x1000:8" or
        "ram:0x401000:4"; the space operand of LOAD/STORE reads "space:ram"."""
        return get("pcode", address=address, level=level)

    @read_tool
    def list_bookmarks(
        type: str | None = None,
        category: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """List bookmarks in address order, each with address, type (Note, Info, Warning, Error,
        Analysis, or another type the program defines), category and comment. `type` keeps one
        type (case-insensitive; INVALID_PARAMETER lists the valid ones), `category` keeps an
        exact category. Analysis bookmarks can be very numerous: filter by type."""
        return get("bookmarks", type=type, category=category, offset=offset, limit=limit)

    @read_tool
    def list_equates(address: str | None = None, offset: int = 0, limit: int = 100) -> Result:
        """List equates (names given to constants in operands, e.g. EINVAL for 0x16), sorted by
        name, each with name, value, value_hex, reference_count and its references (address and
        operand index, up to 32). With `address`, only the equates applied at that address
        (any operand), each with only its references there. Equates created by an enum data
        type are included."""
        return get("equates", address=address, offset=offset, limit=limit)

    @read_tool
    def list_relocations(offset: int = 0, limit: int = 100) -> Result:
        """List the relocation table the loader recorded (ELF/PE/Mach-O relocations; empty for
        most raw firmware): address, type (processor specific number), status (APPLIED,
        UNSUPPORTED...), values (hex), original bytes when kept, length and symbol name. In
        address order, paginated with offset/limit."""
        return get("relocations", offset=offset, limit=limit)

    @read_tool
    def list_entry_points(offset: int = 0, limit: int = 100) -> Result:
        """List the external entry points of the program (program entry, exported symbols,
        reset vectors a loader marked): address, name, namespace, symbol type, whether a function
        exists there, and the symbol source. Same addresses as list_exports, with more detail
        and without needing to guess whether an entry is code."""
        return get("entry_points", offset=offset, limit=limit)


def register_write_tools(write_tool, post) -> None:
    @write_tool
    def undo(count: int = 1, expected_step: str | None = None) -> Result:
        """Revert the last `count` steps of the undo stack (1 to 50), most recent first; an MCP
        write is one step however much it changed (a write_bytes with re-disassembly is
        undone in one go). Returns the names of the steps undone and the new stack state; they
        can be redone with redo. All or nothing as far as the count goes: asking for more
        steps than exist fails (INVALID_PARAMETER) and changes nothing; an empty stack is
        NOT_FOUND. `expected_step` is a guard: the next step must have exactly that name
        (see undo_status), else CONFLICT and nothing is undone. Beware of the stack: in the
        Ghidra GUI it is shared with the user (Edit > Undo), so you may revert their last
        edit; in a headless session, undoing past your own writes reverts the initial
        analysis ("Analyze"). New writes after an undo discard the redo steps."""
        return post("undo", count=count, expected=expected_step)

    @write_tool
    def redo(count: int = 1, expected_step: str | None = None) -> Result:
        """Re-apply the last `count` undone steps (1 to 50). Same rules and result as undo;
        only steps undone and not followed by a new write can be redone (undo_status lists
        them). In the Ghidra GUI the stack is shared with the user."""
        return post("redo", count=count, expected=expected_step)

    @write_tool
    def create_memory_block(
        name: str,
        start: str,
        size: int,
        permissions: str = "rw",
        initialized: bool = True,
        fill_byte: int | None = None,
        volatile: bool = False,
    ) -> Result:
        """Create a memory block, to map RAM, MMIO registers or ROM into a raw firmware.
        `permissions` is "rwx", "r-x", "rw", "r"... (read/write/execute; "---" for none).
        initialized=true stores `size` bytes in the program (at most 16 MiB), filled with
        fill_byte (0 to 255, default 0); initialized=false stores nothing (at most 1 GiB; the
        right choice for peripheral registers) and refuses fill_byte. volatile=true marks
        the memory as changing by itself (MMIO), so the decompiler does not assume reads
        return what was written. `name` is unique (at most 64 characters; NAME_CONFLICT if
        used); a range overlapping an existing block is a CONFLICT that names it. The block is
        not an overlay. Returns name, start, end, size, permissions, initialized and
        is_volatile. Patch its bytes with write_bytes (initialized blocks only)."""
        return post(
            "create_memory_block",
            name=name,
            start=start,
            size=size,
            permissions=permissions,
            initialized=initialized,
            fill_byte=fill_byte,
            volatile=volatile,
        )

    @write_tool
    def set_block_permissions(
        name: str, permissions: str | None = None, volatile: bool | None = None
    ) -> Result:
        """Change the permissions of the memory block called `name` (list them with
        list_segments): `permissions` as "rwx", "r-x", "rw", "---"..., and/or `volatile`
        (true for MMIO). At least one is required; the other keeps its value. Returns the
        previous and new permissions and volatile flag, and whether anything changed. NOT_FOUND
        for an unknown block. Making a block executable lets disassemble_at and
        create_function work in it."""
        if not permissions and volatile is None:
            raise ToolError("[INVALID_PARAMETER] give permissions and/or volatile")
        return post("set_block_permissions", name=name, permissions=permissions, volatile=volatile)

    @write_tool
    def set_image_base(address: str) -> Result:
        """Rebase the program: set the image base to `address`. Every memory block, instruction,
        symbol and reference moves by the difference between the new and the old base (as in
        Ghidra's Memory Map window), so every address you hold becomes stale: read them again
        (list_segments, get_program_info). The address must be in the default address space
        and the rebased memory must fit in it. Setting the current value does nothing
        (changed=false). Returns the previous and new image base and the signed delta."""
        return post("set_image_base", address=address)

    @write_tool
    def set_bookmark(
        address: str, comment: str, type: str = "Note", category: str = ""
    ) -> Result:
        """Set a bookmark at an address in memory: a note shown in Ghidra's Bookmarks window.
        A bookmark is identified by address, type and category: setting the same triple again
        replaces its comment (the previous one is returned). `type` is Note (default), Info,
        Warning, Error or Analysis, or a type the program defines (case-insensitive;
        INVALID_PARAMETER lists them); `category` is free text of up to 64 characters (default
        none); `comment` up to 1024 characters. Returns the bookmark, `created` and
        `previous_comment`."""
        return post("set_bookmark", address=address, comment=comment, type=type, category=category)

    @write_tool
    def delete_bookmark(address: str, type: str = "Note", category: str = "") -> Result:
        """Delete the bookmark identified by address, type and category (the defaults match a
        plain Note without category; list_bookmarks shows what exists). NOT_FOUND if there is
        none, with the bookmarks that do exist at that address. Returns the deleted bookmark."""
        return post("delete_bookmark", address=address, type=type, category=category)

    @write_tool
    def set_equate(address: str, operand_index: int, name: str, value: int) -> Result:
        """Name a constant: apply the equate `name` to operand `operand_index` of the instruction
        (or data) that starts at `address`, which must hold a scalar equal to `value` there
        (decimal or negative; INVALID_PARAMETER lists the scalars it has otherwise). The
        equate is created if needed; one that exists under that name must have the same value
        (NAME_CONFLICT otherwise). Another equate already on that operand and value is replaced
        (`replaced_equate`). Repeating the call changes nothing (reference_created false). The
        decompiler and listing then show the name instead of the number. Names up to 128
        characters."""
        return post(
            "set_equate", address=address, operand_index=operand_index, name=name, value=value
        )

    @write_tool
    def clear_equate(address: str, operand_index: int = 0, name: str | None = None) -> Result:
        """Remove the equate(s) applied to operand `operand_index` of the code unit at `address`;
        `name` narrows it to one equate. An equate left without any reference is deleted from
        the table (`equates_deleted`). NOT_FOUND if the operand has none, listing the equates
        at that address. list_equates(address) shows what is there."""
        return post("clear_equate", address=address, operand_index=operand_index, name=name)

    @write_tool
    def assemble_at(
        address: str,
        instruction: str,
        dry_run: bool = True,
        expected: str | None = None,
        mode: AssemblyMode | None = None,
    ) -> Result:
        """Assemble one instruction ("mov eax, 1", "nop", "bx lr") with Ghidra's assembler for
        the program's language and return its bytes. The assembler is case-sensitive (x86 wants
        "MOV EAX,0x1", ARM "mov r0,#1"): the text is tried as written, then in upper and in
        lower case, and `assembled_as` tells which one worked. With dry_run=true (the default)
        nothing is
        changed: you get `bytes`, `length`, the bytes currently there (`old_bytes`) and the
        instruction decoded there (`old_instruction`). With dry_run=false the bytes are written
        at `address` like write_bytes (initialized, non-overlay block only; the whole
        instructions they overlap are cleared and the neighbors re-disassembled) and the new
        instruction is disassembled there (`redisassembled`); this is one undo step. If the old
        instruction was longer (`old_instruction_length` > `length`) its tail still holds the old
        bytes: fill it with more assemble_at calls (e.g. nop). `expected` (hex bytes of the same
        length as the result) makes the write conditional on the current bytes, like
        write_bytes: CONFLICT otherwise. On ARM the instruction set comes from the TMode
        context at the address; `mode` ("thumb", "arm", "auto") forces it for this
        instruction like disassemble_at (a Thumb address with bit 0 set is accepted) and
        records it for the written bytes. Fails with ASSEMBLY_FAILED (422) for syntax the
        assembler rejects. The first call for a language builds its grammar and can take
        several seconds."""
        if expected:
            _check_hex(expected, "expected")
        return post(
            "assemble_at",
            address=address,
            instruction=instruction,
            dry_run=dry_run,
            expected=expected,
            mode=mode,
        )

    @write_tool
    def reanalyze(
        start: str | None = None, end: str | None = None, timeout_seconds: int = 30
    ) -> Result:
        """Run Ghidra's automatic analysis again, on the whole program or on the range
        start..end (inclusive; give both or neither; NOT_FOUND if the range holds no memory).
        Useful after create_memory_block, set_register_value, disassemble_at, write_bytes or
        assemble_at, which do not analyze: it follows the code you added, creates functions,
        references and strings, and applies the analyzers' options. In a headless session it
        runs inside the call for at most `timeout_seconds` (1 to 80, default 30): the result
        says `completed`, or `timed_out` (the work done so far stays; call it again to go on),
        with functions_before/after, the analysis log (first 4000 characters) and
        elapsed_millis; the whole thing is one undo step. In the Ghidra GUI it only schedules
        the background analysis (`background` true). It can change analysis-derived data
        (function bodies, no-return flags, analysis comments); your own renames and comments
        are kept. CONFLICT if analysis is already running."""
        return post("reanalyze", start=start, end=end, timeout_seconds=timeout_seconds)
