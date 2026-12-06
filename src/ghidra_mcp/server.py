"""MCP tool definitions."""

from __future__ import annotations

import concurrent.futures
import json
import re
import time
from pathlib import Path
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from ghidra_mcp.backend import BackendError, GhidraBackend

CAP_GUI_CONTEXT = "gui_context"

GUI_ONLY_TOOLS = ("get_current_address", "get_current_function")

INSTRUCTIONS = """\
Tools for reverse engineering the program open in Ghidra. Call get_program_info first to confirm
which binary you are working on. Addresses are hex strings such as "0x401000". List tools are
paginated: pass offset/limit and check has_more. Prefer the address-based tools for modifications,
since function names can be ambiguous. To define structs, unions, enums, and typedefs prefer
define_c_types with plain C (no #include or #define); inspect types with get_data_type and use them
with apply_data_type, set_local_variable_type, or set_function_prototype.
"""

HEADLESS_INSTRUCTIONS = """
This server runs Ghidra headless: no Ghidra window is needed. To analyze a file (EXE, DLL, ELF,
firmware...), call open_binary with its absolute path; it imports and auto-analyzes it in its own
project (with --projects-root the project is kept: re-opening the same file content later reuses
that analysis and your renames/comments). Large binaries can take minutes to analyze: if
open_binary returns before the status is "ready", poll ghidra_status. Only one binary is open at a
time; opening another one saves and closes the current one.
"""

# Tool classification. Everything registered before the `if read_only` cut-off in create_server
# is a read tool; everything after it is a write tool and is removed from --read-only sessions.
# Annotations are hints for clients (permission prompts, parallel calls), not a security
# boundary: --read-only is what actually removes the write tools.

# Write tools that are not destructive hints by default: they add things and fail on conflict.
# (destructive, idempotent) per write tool; anything not listed is (True, False).
WRITE_HINTS: dict[str, tuple[bool, bool]] = {
    "rename_function_by_address": (True, True),
    "rename_function": (True, True),
    "rename_data": (True, True),
    "rename_variable": (True, True),
    "set_function_prototype": (True, True),
    "set_local_variable_type": (True, True),
    "set_decompiler_comment": (True, True),
    "set_disassembly_comment": (True, True),
    "write_bytes": (True, True),
    "create_function": (False, False),
    "add_struct_field": (False, False),
    "update_struct_field": (True, True),
    "set_enum_value": (True, True),
    "rename_data_type": (True, True),
    "apply_data_type": (True, True),
}

# Read tools whose output can be large: let clients keep up to this many characters inline.
LARGE_OUTPUT_TOOLS = {
    "decompile_function",
    "decompile_function_by_address",
    "disassemble_function",
    "disassemble_range",
    "list_functions",
    "list_strings",
    "list_data_items",
    "list_data_types",
    "get_data_type",
    "search_bytes",
}
MAX_RESULT_SIZE_CHARS = 200_000


def _title(name: str) -> str:
    words = name.replace("_", " ")
    return words[:1].upper() + words[1:]


def _register(
    mcp: FastMCP,
    fn,
    *,
    read_only: bool,
    destructive: bool = True,
    idempotent: bool = False,
):
    """Registers `fn` as a tool with a title, ToolAnnotations and, for big outputs, _meta."""
    if read_only:
        annotations = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    else:
        annotations = ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=destructive,
            idempotentHint=idempotent,
            openWorldHint=False,
        )
    meta = None
    if fn.__name__ in LARGE_OUTPUT_TOOLS:
        meta = {"anthropic/maxResultSizeChars": MAX_RESULT_SIZE_CHARS}
    return mcp.tool(title=_title(fn.__name__), annotations=annotations, meta=meta)(fn)


Result = dict[str, Any]

OnConflict = Literal["error", "replace", "keep"]


class StructField(BaseModel):
    """A struct or union field."""

    type: str = Field(description='Field type, e.g. "int", "char[16]", "struct node *".')
    name: str | None = Field(None, description="Field name; omit for Ghidra's default name.")
    offset: int | None = Field(
        None, description="Byte offset in a non-packed struct; omit to append after the last field."
    )
    comment: str | None = None
    bit_size: int | None = Field(None, description="Make this a bit field of this many bits.")
    bit_offset: int | None = Field(
        None, description="Bit offset within the storage unit at `offset` (non-packed structs)."
    )


_HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}|\?\?)+")


def _check_hex(value: str, name: str, wildcards: bool) -> None:
    """Rejects obviously malformed hex early; length and content rules are the backend's."""
    tokens = value.split()
    if not tokens:
        raise ToolError(f"[INVALID_PARAMETER] {name} is empty")
    for token in tokens:
        if not _HEX_TOKEN.fullmatch(token) or (not wildcards and "?" in token):
            allowed = "hex bytes such as 48 8b, or ?? for any byte" if wildcards else "hex bytes such as 48 8b"
            raise ToolError(f"[INVALID_PARAMETER] {name} must be {allowed} (got '{token}')")


def _fields_json(fields: list[StructField] | None) -> str | None:
    if fields is None:
        return None
    return json.dumps([f.model_dump(exclude_none=True) for f in fields])


def create_server(
    backend: GhidraBackend,
    host: str = "127.0.0.1",
    port: int = 8081,
    capabilities: set[str] | None = None,
    *,
    read_only: bool = False,
    headless: Any = None,
) -> FastMCP:
    """Builds the MCP server.

    `capabilities` comes from the backend's /health. When it is None (backend not reachable at
    startup) every tool allowed by the session policy is registered.
    `read_only` omits all modification tools, including when capabilities are unknown.
    """
    instructions = INSTRUCTIONS
    if headless is not None and headless.dynamic:
        instructions += HEADLESS_INSTRUCTIONS
        if headless.open_roots:
            roots = ", ".join(str(root) for root in headless.open_roots)
            instructions += f"open_binary only accepts files below: {roots}\n"
    mcp = FastMCP("ghidra-mcp", instructions=instructions, host=host, port=port)

    def read_tool(fn):
        return _register(mcp, fn, read_only=True)

    def write_tool(fn):
        destructive, idempotent = WRITE_HINTS.get(fn.__name__, (True, False))
        return _register(
            mcp, fn, read_only=False, destructive=destructive, idempotent=idempotent
        )
    gui_context = capabilities is None or CAP_GUI_CONTEXT in capabilities

    def call(method: str, endpoint: str, **params: Any) -> Any:
        try:
            return backend.request(method, endpoint, params)
        except BackendError as e:
            raise ToolError(str(e)) from e

    def get(endpoint: str, **params: Any) -> Any:
        return call("GET", endpoint, **params)

    def post(endpoint: str, **params: Any) -> Any:
        return call("POST", endpoint, **params)

    if headless is not None:
        _register_headless_tools(mcp, backend, headless, read_only)

    # ---- Program ---------------------------------------------------------------------------

    @read_tool
    def get_program_info() -> Result:
        """Identify the target program: name, format, language/architecture, compiler spec,
        image base, address range, size, entry points, and hashes."""
        return get("program_info")

    # ---- Listings --------------------------------------------------------------------------

    @read_tool
    def list_functions(offset: int = 0, limit: int = 100, filter: str | None = None) -> Result:
        """List functions (name and entry address), optionally filtered by a case-insensitive
        substring of the name."""
        return get("functions", offset=offset, limit=limit, filter=filter)

    @read_tool
    def list_methods(offset: int = 0, limit: int = 100) -> list[str]:
        """Deprecated: use list_functions. Lists function names only."""
        page = get("functions", offset=offset, limit=limit)
        return [f["name"] for f in page["items"]]

    @read_tool
    def search_functions_by_name(query: str, offset: int = 0, limit: int = 100) -> Result:
        """Search for functions whose name contains the given substring (case-insensitive)."""
        if not query:
            raise ToolError("[MISSING_PARAMETER] query is required")
        return get("functions", offset=offset, limit=limit, filter=query)

    @read_tool
    def list_classes(offset: int = 0, limit: int = 100) -> Result:
        """List class namespaces (fully qualified names)."""
        return get("classes", offset=offset, limit=limit)

    @read_tool
    def list_namespaces(offset: int = 0, limit: int = 100) -> Result:
        """List all non-global namespaces (fully qualified names)."""
        return get("namespaces", offset=offset, limit=limit)

    @read_tool
    def list_segments(offset: int = 0, limit: int = 100) -> Result:
        """List memory blocks with address range, size, and permissions."""
        return get("segments", offset=offset, limit=limit)

    @read_tool
    def list_imports(offset: int = 0, limit: int = 100) -> Result:
        """List imported (external) symbols and their libraries."""
        return get("imports", offset=offset, limit=limit)

    @read_tool
    def list_exports(offset: int = 0, limit: int = 100) -> Result:
        """List exported symbols / entry points."""
        return get("exports", offset=offset, limit=limit)

    @read_tool
    def list_data_items(offset: int = 0, limit: int = 100) -> Result:
        """List defined data with address, label, type, and value."""
        return get("data", offset=offset, limit=limit)

    @read_tool
    def list_strings(offset: int = 0, limit: int = 200, filter: str | None = None) -> Result:
        """List defined strings with their addresses, optionally filtered by a case-insensitive
        substring of the content."""
        return get("strings", offset=offset, limit=limit, filter=filter)

    # ---- Functions -------------------------------------------------------------------------

    @read_tool
    def get_function_by_address(address: str) -> Result:
        """Get the function at or containing an address: name, signature, body range,
        calling convention."""
        return get("function", address=address)

    if gui_context:

        @read_tool
        def get_current_address() -> Result:
            """Get the address currently selected in the Ghidra GUI listing."""
            return get("current_address")

        @read_tool
        def get_current_function() -> Result:
            """Get the function containing the address currently selected in the Ghidra GUI."""
            return get("current_function")

    @read_tool
    def decompile_function(name: str) -> Result:
        """Decompile a function by name and return C pseudocode. Fails if the name is ambiguous;
        use decompile_function_by_address in that case."""
        return get("decompile", name=name)

    @read_tool
    def decompile_function_by_address(address: str) -> Result:
        """Decompile the function at or containing an address and return C pseudocode."""
        return get("decompile_function", address=address)

    @read_tool
    def disassemble_function(address: str, offset: int = 0, limit: int = 500) -> Result:
        """Disassemble the instructions in a function's body (address, bytes, instruction,
        end-of-line comment)."""
        return get("disassemble_function", address=address, offset=offset, limit=limit)

    @read_tool
    def disassemble_range(
        start: str,
        end: str | None = None,
        length: int | None = None,
        offset: int = 0,
        limit: int = 500,
    ) -> Result:
        """List the code units of an address range [start, end) or [start, start + length),
        inside a function or not (give exactly one of end and length; at most 65536 bytes). Use
        it instead of disassemble_function for code the analysis missed (padding, data in code,
        a routine without a function) and to check what lies between functions. Each line has
        address, kind, length, bytes (hex), instruction text and the end-of-line comment: kind
        "instruction" or "data" for what exists already, "undefined" for bytes that are neither
        (up to 16 consecutive bytes per line, instruction "??"). A unit that contains `start`
        is listed from its own first byte; addresses without memory are skipped. It never
        changes the program. To turn undefined code into a function, call create_function."""
        if (end is None) == (length is None):
            raise ToolError("[INVALID_PARAMETER] give exactly one of end or length")
        return get(
            "disassemble_range", start=start, end=end, length=length, offset=offset, limit=limit
        )

    # ---- References ------------------------------------------------------------------------

    @read_tool
    def get_xrefs_to(address: str, offset: int = 0, limit: int = 100) -> Result:
        """List references to an address, with the function each reference comes from."""
        return get("xrefs_to", address=address, offset=offset, limit=limit)

    @read_tool
    def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> Result:
        """List references from a single instruction or data address."""
        return get("xrefs_from", address=address, offset=offset, limit=limit)

    @read_tool
    def get_function_xrefs(
        name: str | None = None, address: str | None = None, offset: int = 0, limit: int = 100
    ) -> Result:
        """List references to a function's entry point, by name or (preferably) address."""
        if not name and not address:
            raise ToolError("[MISSING_PARAMETER] name or address is required")
        return get("function_xrefs", name=name, address=address, offset=offset, limit=limit)

    @read_tool
    def get_function_calls(
        address: str,
        direction: Literal["both", "callers", "callees"] = "both",
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """Function-level call graph, one level deep. Callers are call sites that reach this
        function; callees are calls made from anywhere in its body, including indirect calls
        (direct=false). offset/limit apply to each list separately."""
        return get(
            "function_calls", address=address, direction=direction, offset=offset, limit=limit
        )

    # ---- Memory ----------------------------------------------------------------------------

    @read_tool
    def read_memory(address: str, length: int = 64) -> Result:
        """Read up to 4096 bytes of program memory as hex and ASCII. Unmapped or uninitialized
        bytes are shown as '??' and listed in `gaps`."""
        return get("read_memory", address=address, length=length)

    @read_tool
    def get_bytes(address: str, length: int = 64) -> Result:
        """Read up to 4096 bytes of program memory as compact hex ("48 8b 05 ..."), without the
        ASCII column of read_memory. Unmapped or uninitialized bytes are shown as '??' and listed
        in `gaps`. The result's `bytes` can be passed as `expected` to write_bytes."""
        return get("get_bytes", address=address, length=length)

    @read_tool
    def search_bytes(
        pattern: str,
        start: str | None = None,
        end: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """Search initialized program memory for a byte pattern, e.g. "48 8B ?? 10" where each
        byte is two hex digits and ?? matches any byte (1 to 256 bytes, at least one exact byte).
        Optional start/end (inclusive hex addresses) restrict the range. Returns matching
        addresses with the bytes found there and the containing function, if any. Paginated with
        offset/limit; the search walks at most 10000 matches and sets `truncated` when it stops
        there (then `total` is only a lower bound: narrow the range with start/end)."""
        _check_hex(pattern, "pattern", wildcards=True)
        return get("search_bytes", pattern=pattern, start=start, end=end, offset=offset,
                   limit=limit)

    # ---- Data types (read-only part) -------------------------------------------------------

    @read_tool
    def list_data_types(
        filter: str | None = None,
        category: str | None = None,
        kind: Literal["struct", "union", "enum", "typedef", "function", "pointer", "array",
                      "builtin", "other"] | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """List data types (name, path, kind, size), optionally filtered by a case-insensitive
        name substring, a category such as "/ghidra-mcp", and kind. Pointers and arrays are only
        listed when kind asks for them."""
        return get("data_types", filter=filter, category=category, kind=kind, offset=offset,
                   limit=limit)

    @read_tool
    def get_data_type(name: str) -> Result:
        """Get a data type's full definition: fields with offsets for structs and unions, values
        for enums, the base type of typedefs, and a C declaration. `name` may be a C type name or
        a full path such as "/ghidra-mcp/foo"."""
        return get("data_type", name=name)

    @read_tool
    def list_data_type_categories(offset: int = 0, limit: int = 200) -> Result:
        """List data type category paths."""
        return get("data_type_categories", offset=offset, limit=limit)

    # Unknown/hidden tool names are rejected by FastMCP before any backend request.
    if read_only:
        return mcp

    # ---- Modifications ---------------------------------------------------------------------

    @write_tool
    def rename_function_by_address(function_address: str, new_name: str) -> Result:
        """Rename the function at or containing an address."""
        return post(
            "rename_function_by_address", function_address=function_address, new_name=new_name
        )

    @write_tool
    def rename_function(old_name: str, new_name: str) -> Result:
        """Rename a function by its current name. Fails if the name is ambiguous; prefer
        rename_function_by_address."""
        return post("rename_function", old_name=old_name, new_name=new_name)

    @write_tool
    def rename_data(address: str, new_name: str) -> Result:
        """Rename the label of defined data (or an existing symbol) at an address."""
        return post("rename_data", address=address, new_name=new_name)

    @write_tool
    def rename_variable(
        old_name: str,
        new_name: str,
        function_address: str | None = None,
        function_name: str | None = None,
    ) -> Result:
        """Rename a local variable or parameter as shown in the decompiler. Identify the function
        by function_address (preferred) or function_name."""
        if not function_address and not function_name:
            raise ToolError("[MISSING_PARAMETER] function_address or function_name is required")
        return post(
            "rename_variable",
            function_address=function_address,
            function_name=function_name,
            old_name=old_name,
            new_name=new_name,
        )

    @write_tool
    def set_function_prototype(function_address: str, prototype: str) -> Result:
        """Set a function's signature from a C prototype, e.g. "int foo(char *buf, int len)"."""
        return post("set_function_prototype", function_address=function_address, prototype=prototype)

    @write_tool
    def set_local_variable_type(function_address: str, variable_name: str, new_type: str) -> Result:
        """Set the data type of a decompiler variable, e.g. "char *", "DWORD", "MY_STRUCT *"."""
        return post(
            "set_local_variable_type",
            function_address=function_address,
            variable_name=variable_name,
            new_type=new_type,
        )

    @write_tool
    def set_decompiler_comment(address: str, comment: str) -> Result:
        """Set the pre-comment at an address (shown in the decompiler). An empty comment clears
        it."""
        return post("set_decompiler_comment", address=address, comment=comment)

    @write_tool
    def set_disassembly_comment(address: str, comment: str) -> Result:
        """Set the end-of-line comment at an address (shown in the disassembly). An empty comment
        clears it."""
        return post("set_disassembly_comment", address=address, comment=comment)

    @write_tool
    def write_bytes(address: str, bytes: str, expected: str | None = None) -> Result:
        """Patch program memory: write hex bytes such as "90 90 c3" (1 to 1024 bytes, no ??) at an
        address of the Ghidra database; nothing is changed in a running process. Only initialized,
        non-overlay blocks are writable and the write cannot run past the end of its block. With
        `expected` (hex, same length), the write only happens if the current bytes match it,
        otherwise the call fails with CONFLICT and writes nothing. Returns old_bytes and
        new_bytes; to undo, call write_bytes with bytes=old_bytes and expected=new_bytes.
        Instructions overlapping the patch are cleared and re-disassembled from their former start
        addresses (`instructions_cleared`, `redisassembled`); if redisassembled is false, or the
        new bytes should form code where there was none, disassemble that area again yourself.
        Defined data, labels, comments and function bodies are not modified."""
        _check_hex(bytes, "bytes", wildcards=False)
        if expected:
            _check_hex(expected, "expected", wildcards=False)
        return post("write_bytes", address=address, bytes=bytes, expected=expected)

    @write_tool
    def create_function(
        address: str, name: str | None = None, disassemble: bool = True
    ) -> Result:
        """Create a function at an address, for code that automatic analysis missed (typical in
        raw firmware). If there is no instruction there yet and disassemble is true, it
        disassembles from the address first (the memory must be executable); the body follows
        the control flow. `name` is optional (default FUN_<address>). Fails with NAME_CONFLICT
        if a function already contains the address and with DISASSEMBLY_FAILED if the bytes
        cannot be decoded as code. It does not re-run auto-analysis. Returns the new function
        (same fields as get_function_by_address) and instructions_created. Find candidate
        addresses with disassemble_range (lines of kind "undefined")."""
        return post("create_function", address=address, name=name, disassemble=disassemble)

    # ---- Data types (modifications) --------------------------------------------------------

    @write_tool
    def define_c_types(
        source: str, category: str | None = None, on_conflict: OnConflict = "error"
    ) -> Result:
        """Define data types from C declarations: structs, unions, enums, typedefs, and function
        pointer types, e.g. "struct node { int value; struct node *next; };". Declarations may use
        types that already exist in the program. The preprocessor is not run, so #include and
        #define are not allowed. Types go into `category` (default "/ghidra-mcp"). on_conflict
        decides what happens when a type of the same name already exists there."""
        return post("define_c_types", source=source, category=category, on_conflict=on_conflict)

    @write_tool
    def create_struct(
        name: str,
        fields: list[StructField] | None = None,
        size: int | None = None,
        packing_enabled: bool = False,
        category: str | None = None,
        description: str | None = None,
        on_conflict: OnConflict = "error",
    ) -> Result:
        """Create a struct. With packing_enabled=false (the default) fields are placed exactly at
        their byte offsets and gaps stay undefined; `size` pre-sizes the struct, which is useful
        when only some fields are known. With packing_enabled=true Ghidra lays fields out using
        the compiler's alignment rules and offsets must be omitted. Fields may refer to the struct
        itself, e.g. "name *"."""
        return post(
            "create_struct",
            name=name,
            fields=_fields_json(fields),
            size=size,
            packing_enabled=packing_enabled,
            category=category,
            description=description,
            on_conflict=on_conflict,
        )

    @write_tool
    def create_union(
        name: str,
        fields: list[StructField],
        category: str | None = None,
        description: str | None = None,
        on_conflict: OnConflict = "error",
    ) -> Result:
        """Create a union. Field offsets must be omitted."""
        return post(
            "create_union",
            name=name,
            fields=_fields_json(fields),
            category=category,
            description=description,
            on_conflict=on_conflict,
        )

    @write_tool
    def create_enum(
        name: str,
        values: dict[str, int],
        size: Literal[1, 2, 4, 8] = 4,
        category: str | None = None,
        description: str | None = None,
        on_conflict: OnConflict = "error",
    ) -> Result:
        """Create an enum from a mapping of names to values, e.g. {"RED": 0, "GREEN": 1}. `size`
        is the enum's size in bytes."""
        return post(
            "create_enum",
            name=name,
            values=json.dumps(values),
            size=size,
            category=category,
            description=description,
            on_conflict=on_conflict,
        )

    @write_tool
    def create_typedef(
        name: str, base_type: str, category: str | None = None, on_conflict: OnConflict = "error"
    ) -> Result:
        """Create a typedef, e.g. name="HANDLE_T", base_type="void *"."""
        return post("create_typedef", name=name, base_type=base_type, category=category,
                    on_conflict=on_conflict)

    @write_tool
    def create_function_definition(
        prototype: str, category: str | None = None, on_conflict: OnConflict = "error"
    ) -> Result:
        """Create a function signature type from a C prototype, e.g. "int callback(void *ctx)".
        Use a pointer to it ("callback *") as a struct field or variable type."""
        return post("create_function_definition", prototype=prototype, category=category,
                    on_conflict=on_conflict)

    @write_tool
    def add_struct_field(name: str, field: StructField) -> Result:
        """Add a field to an existing struct or union. In a non-packed struct, a field with an
        offset replaces undefined bytes there (growing the struct if needed); without an offset it
        is appended."""
        return post(
            "add_struct_field", name=name, field=json.dumps(field.model_dump(exclude_none=True))
        )

    @write_tool
    def update_struct_field(
        name: str,
        field_name: str | None = None,
        offset: int | None = None,
        new_name: str | None = None,
        new_type: str | None = None,
        comment: str | None = None,
    ) -> Result:
        """Rename, retype, or comment a struct or union field, identified by field_name or by its
        byte offset (structs only). A larger new type must fit into the undefined bytes after the
        field. An empty comment clears it."""
        if not field_name and offset is None:
            raise ToolError("[MISSING_PARAMETER] field_name or offset is required")
        return post(
            "update_struct_field",
            name=name,
            field_name=field_name,
            offset=offset,
            new_name=new_name,
            new_type=new_type,
            comment=comment,
        )

    @write_tool
    def delete_struct_field(
        name: str, field_name: str | None = None, offset: int | None = None
    ) -> Result:
        """Delete a struct or union field, identified by field_name or by byte offset. In a
        non-packed struct the field's bytes become undefined and later fields keep their
        offsets."""
        if not field_name and offset is None:
            raise ToolError("[MISSING_PARAMETER] field_name or offset is required")
        return post("delete_struct_field", name=name, field_name=field_name, offset=offset)

    @write_tool
    def set_enum_value(
        name: str, value_name: str, value: int, comment: str | None = None
    ) -> Result:
        """Add a value to an enum, or change an existing one."""
        return post("set_enum_value", name=name, value_name=value_name, value=value,
                    comment=comment)

    @write_tool
    def delete_enum_value(name: str, value_name: str) -> Result:
        """Remove a value from an enum."""
        return post("delete_enum_value", name=name, value_name=value_name)

    @write_tool
    def rename_data_type(name: str, new_name: str) -> Result:
        """Rename a data type. Uses of it are updated."""
        return post("rename_data_type", name=name, new_name=new_name)

    @write_tool
    def delete_data_type(name: str) -> Result:
        """Delete a data type. Data, variables, and fields that used it become undefined."""
        return post("delete_data_type", name=name)

    @write_tool
    def apply_data_type(address: str, type: str, clear_existing: bool = False) -> Result:
        """Define data of a type at an address, e.g. lay a struct over a global or vtable. Fails
        if other data is in the way unless clear_existing is true."""
        return post("apply_data_type", address=address, type=type, clear_existing=clear_existing)

    return mcp


def _register_headless_tools(mcp: FastMCP, backend, session, read_only: bool) -> None:
    from ghidra_mcp.headless import HeadlessError

    def check_allowed(binary: Path) -> None:
        roots = session.open_roots
        if roots and not any(binary.is_relative_to(root) for root in roots):
            allowed = ", ".join(str(root) for root in roots)
            raise ToolError(f"{binary} is outside the allowed directories: {allowed}")

    def wait_for(wait_seconds: float) -> Result:
        deadline = time.monotonic() + max(0.0, min(wait_seconds, 600.0))
        while True:
            remaining = deadline - time.monotonic()
            if backend.wait_ready(max(0.0, min(remaining, 1.0))):
                break
            if remaining <= 0:
                break
        info = session.describe()
        if info["status"] == "failed":
            raise ToolError(f"Opening {info['binary']} failed: {info['error']}")
        if info["status"] != "ready":
            info["hint"] = "Still loading/analyzing; call ghidra_status later."
        return info

    if session.dynamic:

        def open_binary(
            path: str,
            analyze: bool = True,
            wait_seconds: float = 120,
            language: str | None = None,
            compiler: str | None = None,
        ) -> Result:
            """Open a binary (EXE, DLL, SO, ELF, firmware...) in headless Ghidra: imports it into
            its own project (kept between runs when the server has --projects-root) and
            auto-analyzes it. Closes and saves the previously open binary. Waits up to
            wait_seconds for analysis, then returns the status ("ready", or still
            "importing"/"analyzing": poll ghidra_status). language and compiler (e.g.
            "x86:LE:64:default", "windows") are only needed for raw binaries."""
            binary = Path(path).expanduser()
            if not binary.is_absolute():
                raise ToolError(f"Pass an absolute path, got: {path}")
            binary = binary.resolve()
            if not binary.is_file():
                raise ToolError(f"File not found: {binary}")
            check_allowed(binary)
            session.request_open(session.options_for(binary, analyze, language, compiler))
            return wait_for(wait_seconds)

        # Writes project files and replaces the open program, but destroys nothing.
        _register(mcp, open_binary, read_only=False, destructive=False, idempotent=True)

    def ghidra_status(wait_seconds: float = 0) -> Result:
        """Which binary is open and whether it is ready ("no program", "queued", "opening project",
        "importing", "analyzing", "ready" or "failed"). Optionally waits up to wait_seconds for
        the current load to finish."""
        if wait_seconds > 0:
            return wait_for(wait_seconds)
        return session.describe()

    _register(mcp, ghidra_status, read_only=True)

    if not read_only:

        def save_program() -> Result:
            """Save the open program (renames, comments, types) to its Ghidra project now.
            Changes are also saved automatically when another binary is opened or the server
            stops. Fails while a binary is still loading or analyzing."""
            status = backend.status
            if status != "ready":
                raise ToolError(
                    f'Nothing to save yet (status: "{status}"); call ghidra_status first.'
                )
            try:
                return session.call_on_main(session.save_program).result(timeout=120)
            except HeadlessError as e:
                raise ToolError(str(e)) from e
            except concurrent.futures.TimeoutError as e:
                raise ToolError("Ghidra is busy; the save did not start within 120 s") from e

        _register(mcp, save_program, read_only=False, destructive=False, idempotent=True)
