"""MCP tool definitions."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Literal

import anyio.to_thread
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field, StrictInt

from ghidra_mcp import tools_re2
from ghidra_mcp.backend import BackendError, GhidraBackend
from ghidra_mcp.schemas import output_schema_for

logger = logging.getLogger("ghidra_mcp.server")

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
    "disassemble_at": (False, True),
    "set_register_value": (True, True),
    "set_comment": (True, True),
    "create_label": (False, False),
    "set_function_attributes": (True, True),
    "add_reference": (False, True),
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
    "emulate_function",
    "get_call_graph",
    "list_symbols",
}
MAX_RESULT_SIZE_CHARS = 200_000

# Limits of emulate_function, checked here for a fast error and again by the backend.
EMU_MAX_STEPS = 5_000_000
EMU_MIN_STACK = 0x100
EMU_MAX_STACK = 1 << 20
EMU_MAX_MEMORY_BUFFERS = 64
EMU_MAX_MEMORY_INPUT = 1 << 20
EMU_MAX_READ_RANGES = 16
EMU_MAX_READ = 0x10000
EMU_MAX_READ_TOTAL = 0x20000
EMU_MAX_REGISTERS = 64
EMU_MAX_READ_REGISTERS = 128
EMU_MAX_STOP_ADDRESSES = 16
EMU_MAX_TIMEOUT = 60

# The second batch of reverse-engineering tools lives in tools_re2.py.
WRITE_HINTS.update(tools_re2.WRITE_HINTS)
LARGE_OUTPUT_TOOLS.update(tools_re2.LARGE_OUTPUT_TOOLS)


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
    registered = mcp.tool(title=_title(fn.__name__), annotations=annotations, meta=meta)(fn)
    _publish_output_schema(mcp, fn.__name__)
    return registered


def _publish_output_schema(mcp: FastMCP, name: str) -> None:
    """Gives the tool the real JSON Schema of its answer (ghidra_mcp.schemas).

    Tools return a plain dict (`Result`), so FastMCP would only publish "an object". Annotating
    them with the shapes would make FastMCP rebuild every answer through pydantic (dropping
    unknown fields, adding the missing optional ones as null); instead the answer is kept as the
    backend sent it and only the schema that describes it is replaced."""
    schema = output_schema_for(name)
    if schema is None:
        return
    try:
        mcp._tool_manager.get_tool(name).fn_metadata.output_schema = schema
    except AttributeError:  # the SDK changed its internals: keep its generic schema
        logger.warning("Cannot set the output schema of %s with this version of the mcp SDK", name)


Result = dict[str, Any]

OnConflict = Literal["error", "replace", "keep"]
DisassemblyMode = Literal["thumb", "arm", "auto"]
CommentKind = Literal["pre", "post", "eol", "plate", "repeatable"]


class EmulationBuffer(BaseModel):
    """Bytes to place in the emulated memory before running."""

    address: str = Field(description='Address, e.g. "0x20000000".')
    bytes: str = Field(description='Hex bytes, e.g. "de ad be ef" (at most 1 MiB in all buffers).')


class EmulationRange(BaseModel):
    """A range of emulated memory to return after the run."""

    address: str = Field(description='Address, e.g. "0x20000000".')
    length: int = Field(description="Number of bytes, 1 to 65536 (131072 in all ranges).")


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


# How often a client that asked for progress hears about a load that is still running, and how
# often the wait loop looks at the backend (so a load that ends is noticed at once).
PROGRESS_INTERVAL = 1.0
WAIT_POLL = 0.5


def progress_notification(info: dict) -> tuple[float, float, str] | None:
    """The (progress, total, message) of a `notifications/progress` for a ghidra_status result.

    progress counts steps: the steps already finished plus the fraction of the current step,
    out of `steps`. Inside "analyzing" that fraction is the analyzers started so far out of the
    enabled ones (the current analyzer counting for its own percent): a rough figure, since not
    every enabled analyzer runs and some run again, but one that does not restart with each
    analyzer; elsewhere it is the percent of the monitor's task (0 when it reports none).
    ProgressReporter keeps the values it sends increasing. The message says where the load
    really is. None when `info` carries no progress."""
    progress = info.get("progress")
    if not progress:
        return None
    steps = progress["steps"]
    step = progress["step"]
    inner = (progress.get("percent") or 0.0) / 100.0
    enabled = progress.get("analyzers_enabled")
    started = progress.get("analyzers_started")
    if info.get("status") == "ready":
        value = float(steps)
    else:
        value = float(max(0, step - 1))
        if enabled and started:
            value += min(0.99, (started - 1 + inner) / enabled)
        elif progress.get("percent") is not None:
            value += min(0.99, inner)
    text = progress["phase"]
    if step:
        text += f" (step {step}/{steps})"
    if enabled and started:
        text += f", analyzer {started} of {enabled} started"
    if progress.get("message"):
        text += f": {progress['message']}"
    if progress.get("maximum"):
        text += f" {progress.get('current') or 0}/{progress['maximum']}"
        if progress.get("percent") is not None:
            text += f" ({progress['percent']:g}%)"
    if progress.get("address"):
        text += f" at {progress['address']}"
    return value, float(steps), text


class ProgressReporter:
    """Sends MCP progress notifications for one tool call, at most once per `interval` seconds.

    Does nothing unless the client put a progressToken in the request, nor when the tool runs
    outside a request (tests call tools directly). A failing notification (client gone) turns
    the reporter off instead of failing the tool."""

    def __init__(self, ctx: Context | None, interval: float | None = None):
        self.interval = PROGRESS_INTERVAL if interval is None else interval
        self.ctx = ctx if self._has_token(ctx) else None
        self._last_sent = float("-inf")
        self._last_value = float("-inf")

    @staticmethod
    def _has_token(ctx) -> bool:
        try:
            meta = ctx.request_context.meta
        except (AttributeError, ValueError):  # no context, or none outside a request
            return False
        return getattr(meta, "progressToken", None) is not None

    @property
    def active(self) -> bool:
        return self.ctx is not None

    async def report(self, info: dict, force: bool = False) -> None:
        if self.ctx is None:
            return
        now = time.monotonic()
        if not force and now - self._last_sent < self.interval:
            return
        notification = progress_notification(info)
        if notification is None:
            return
        value, total, message = notification
        # The protocol wants progress to increase with every notification.
        value = max(value, self._last_value + 1e-6)
        self._last_sent = now
        self._last_value = value
        try:
            await self.ctx.report_progress(value, total, message)
        except Exception:  # noqa: BLE001 - progress is best effort
            logger.debug("Progress notification failed; no more will be sent", exc_info=True)
            self.ctx = None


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
        calling convention, thunk/external flags, no_return, inline and tags."""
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

    @read_tool
    def get_call_graph(
        address: str,
        direction: Literal["callees", "callers"] = "callees",
        depth: int = 2,
        max_nodes: int = 200,
    ) -> Result:
        """Call graph around a function, breadth-first: the functions it calls (direction
        "callees") or the functions that call it ("callers"), up to `depth` levels (1 to 10) and
        `max_nodes` functions (1 to 1000). Returns `nodes` (name, address, depth from the root,
        external, thunk) and `edges` (from caller to callee, with `cycle` true on the edge that
        closes a cycle, recursion included; cycles are never followed twice). `truncated` is true
        when max_nodes cut the graph; `depth_limited` is true when functions at the last level
        have neighbors that were not followed (raise depth). Unlike get_function_calls, it
        follows several levels but does not list call sites."""
        return get("call_graph", address=address, direction=direction, depth=depth,
                   max_nodes=max_nodes)

    @read_tool
    def get_function_variables(address: str) -> Result:
        """List the variables of the function at or containing an address as the decompiler sees
        them (the names rename_variable and set_local_variable_type use): parameters in order,
        then locals by name. Each has name, type, size, kind ("parameter" or "local"), index
        (parameters), storage (e.g. "Stack[-0x14]:4" or "EDI:4"), stack_offset (stack variables)
        and register (register variables). Runs the decompiler; at most 1000 variables
        (`truncated`)."""
        return get("function_variables", address=address)

    @read_tool
    def list_jump_tables(address: str) -> Result:
        """List the jump tables (switch statements) the decompiler recovered in the function at
        or containing an address: for each, the address of the indirect jump (switch_address),
        the case targets (`cases`: address and the case value; the default target, if listed, has
        a null value; at most 1024, then `truncated`) and, when the decompiler reports it, where
        the table is read from (`load_tables`: address, entry size, count). The list is empty if the function has no switch or the decompiler could not
        resolve it. Runs the decompiler."""
        return get("jump_tables", address=address)

    # ---- Comments and symbols (read-only part) ---------------------------------------------

    @read_tool
    def get_comments(address: str) -> Result:
        """Get the five comments at an address: pre, post, eol (end of line), plate and
        repeatable (null when there is none). The address must be in memory."""
        return get("comments", address=address)

    @read_tool
    def list_symbols(
        namespace: str | None = None,
        filter: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """List symbols in address order: labels, functions, classes, namespaces and libraries
        (not parameters or local variables), each with name, address, namespace, type, source
        (USER_DEFINED, IMPORTED, ANALYSIS or DEFAULT), primary and external. `namespace` keeps
        only the direct members of one namespace ("Global" for the global one, "A::B" for a
        nested one; NOT_FOUND if it does not exist). `filter` is a case-insensitive substring of
        the qualified name."""
        return get("symbols", namespace=namespace, filter=filter, offset=offset, limit=limit)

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

    # ---- Emulation -------------------------------------------------------------------------

    @read_tool
    def emulate_function(
        address: str,
        registers: dict[str, str | StrictInt] | None = None,
        memory: list[EmulationBuffer] | None = None,
        mode: DisassemblyMode = "auto",
        stack_size: int = 0x10000,
        max_steps: int = 100_000,
        stop_at: list[str] | None = None,
        end: str | None = None,
        read_registers: list[str] | None = None,
        read_memory: list[EmulationRange] | None = None,
        trace: bool = False,
        skip_calls: bool = False,
        call_return_value: str | StrictInt | None = None,
        timeout_seconds: int = 30,
    ) -> Result:
        """Emulate code starting at `address` with Ghidra's p-code emulator, to decrypt a string
        table, compute a checksum or a key derivation without the hardware. Nothing runs natively
        and the program is NOT modified: the emulator works on its own copy of the memory, loaded
        lazily from the program's initialized blocks. Every call starts from a fresh state.
        Setup: `registers` maps register names (case-insensitive, as Ghidra names them: RDI on
        x86-64, r0 on ARM) to a decimal or 0x-hex value (arguments: RDI/RSI/RDX/RCX/R8/R9 for
        System V, RCX/RDX/R8/R9 for Windows, r0-r3 on ARM; the program counter is `address`);
        `memory` places hex bytes at addresses (an encrypted buffer, a key) and shadows the
        program's bytes there; a zero-filled stack of `stack_size` bytes (256 to 1048576) is put
        at a free address, with a sentinel return address (on the stack, or in the link register
        LR/ra) so that the end of the function is detected. On ARM, `mode` thumb/arm/auto works as
        in disassemble_at (an address with bit 0 set is Thumb); ignored elsewhere. Execution stops
        at the first of (stop_reason): returned (the function returned), stop_at (the pc reached
        one of `stop_at` or `end`, before running it), max_steps (1 to 5000000, default 100000
        instructions), timeout (`timeout_seconds`, 1 to 60, default 30), external_call (a call or
        jump to an import or a thunk to one: not emulated; `external_function` names it and
        stop_address is the instruction), unmapped_read / unmapped_write (memory outside the
        program, buffers and stack: stop_address), mmio_read / mmio_write (volatile blocks,
        peripherals are not emulated), unmapped_pc (the pc is not in executable memory),
        invalid_instruction, interrupt (syscall, svc, int), unimplemented, memory_error,
        emulation_error (see `detail`). With skip_calls, a call to an external function is not
        stopped on but skipped: the return register gets `call_return_value` (default 0) and the
        run continues after the call (listed in skipped_calls; calls through a computed address
        that Ghidra could not resolve still stop). Returns stop_reason, steps (instructions
        run), final_pc, returned, registers (`read_registers`, else the pc, stack pointer, link,
        argument, return and callee-saved registers) as padded hex, memory (one entry per
        `read_memory` range, at most 16 of 65536 bytes: bytes as hex, ascii, error if unmapped),
        and with trace=true the instruction addresses run (at most 10000, `trace_truncated`).
        Requests are served one at a time: a long emulation delays other tool calls. Verified on
        x86-64 and ARM/Thumb; other processors may work but are not tested."""
        if not 1 <= max_steps <= EMU_MAX_STEPS:
            raise ToolError(f"[INVALID_PARAMETER] max_steps must be between 1 and {EMU_MAX_STEPS}")
        if not EMU_MIN_STACK <= stack_size <= EMU_MAX_STACK:
            raise ToolError(
                f"[INVALID_PARAMETER] stack_size must be between {EMU_MIN_STACK} and {EMU_MAX_STACK}"
            )
        if not 1 <= timeout_seconds <= EMU_MAX_TIMEOUT:
            raise ToolError(
                f"[INVALID_PARAMETER] timeout_seconds must be between 1 and {EMU_MAX_TIMEOUT}"
            )
        if registers is not None:
            if len(registers) > EMU_MAX_REGISTERS:
                raise ToolError(f"[INVALID_PARAMETER] registers has at most {EMU_MAX_REGISTERS} entries")
            for name in registers:
                if not name.strip():
                    raise ToolError("[INVALID_PARAMETER] register names must not be empty")
            registers = {name: str(value) for name, value in registers.items()}
        if memory is not None:
            if len(memory) > EMU_MAX_MEMORY_BUFFERS:
                raise ToolError(
                    f"[INVALID_PARAMETER] memory has at most {EMU_MAX_MEMORY_BUFFERS} buffers"
                )
            total = 0
            for buffer in memory:
                _check_hex(buffer.bytes, "memory.bytes", wildcards=False)
                total += len("".join(buffer.bytes.split())) // 2
            if total > EMU_MAX_MEMORY_INPUT:
                raise ToolError(
                    f"[INVALID_PARAMETER] memory buffers are limited to {EMU_MAX_MEMORY_INPUT} bytes"
                )
        if read_memory is not None:
            if len(read_memory) > EMU_MAX_READ_RANGES:
                raise ToolError(
                    f"[INVALID_PARAMETER] read_memory has at most {EMU_MAX_READ_RANGES} ranges"
                )
            for item in read_memory:
                if not 1 <= item.length <= EMU_MAX_READ:
                    raise ToolError(
                        f"[INVALID_PARAMETER] read_memory.length must be between 1 and {EMU_MAX_READ}"
                    )
            if sum(item.length for item in read_memory) > EMU_MAX_READ_TOTAL:
                raise ToolError(
                    f"[INVALID_PARAMETER] read_memory is limited to {EMU_MAX_READ_TOTAL} bytes in total"
                )
        if read_registers is not None and len(read_registers) > EMU_MAX_READ_REGISTERS:
            raise ToolError(
                f"[INVALID_PARAMETER] read_registers has at most {EMU_MAX_READ_REGISTERS} entries"
            )
        if stop_at is not None and len(stop_at) > EMU_MAX_STOP_ADDRESSES:
            raise ToolError(
                f"[INVALID_PARAMETER] stop_at has at most {EMU_MAX_STOP_ADDRESSES} addresses"
            )
        return post(
            "emulate_function",
            address=address,
            registers=json.dumps(registers) if registers is not None else None,
            memory=json.dumps([b.model_dump() for b in memory]) if memory is not None else None,
            mode=mode,
            stack_size=stack_size,
            max_steps=max_steps,
            stop_at=json.dumps(stop_at) if stop_at is not None else None,
            end=end,
            read_registers=json.dumps(read_registers) if read_registers is not None else None,
            read_memory=(
                json.dumps([r.model_dump() for r in read_memory]) if read_memory is not None else None
            ),
            trace=trace,
            skip_calls=skip_calls,
            call_return_value=str(call_return_value) if call_return_value is not None else None,
            timeout_seconds=timeout_seconds,
        )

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

    tools_re2.register_read_tools(read_tool, get)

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
        address: str,
        name: str | None = None,
        disassemble: bool = True,
        mode: DisassemblyMode | None = None,
    ) -> Result:
        """Create a function at an address, for code that automatic analysis missed (typical in
        raw firmware). If there is no instruction there yet and disassemble is true, it
        disassembles from the address first (the memory must be executable); the body follows
        the control flow. `name` is optional (default FUN_<address>). Fails with NAME_CONFLICT
        if a function already contains the address and with DISASSEMBLY_FAILED if the bytes
        cannot be decoded as code. It does not re-run auto-analysis. Returns the new function
        (same fields as get_function_by_address) and instructions_created. Find candidate
        addresses with disassemble_range (lines of kind "undefined"). On ARM, `mode` ("thumb",
        "arm" or "auto") picks the instruction set used if it has to disassemble first (see
        disassemble_at: a Thumb address with bit 0 set is accepted and the bit is removed);
        without `mode` the current context applies, as before. It is ignored if code already
        exists at the address and on other processors."""
        return post("create_function", address=address, name=name, disassemble=disassemble,
                    mode=mode)

    @write_tool
    def disassemble_at(
        address: str, mode: DisassemblyMode = "auto", length: int | None = None
    ) -> Result:
        """Disassemble at an address, for code that automatic analysis did not reach (it does not
        create a function: use create_function for that, or follow with it). Without `length` it
        follows the control flow from the address; with `length` (1 to 65536) it disassembles
        only the bytes of [address, address + length), clipped to the memory block. The memory
        must be initialized and executable, with no defined data in the way. On ARM, `mode`
        "thumb" or "arm" sets the TMode register for this disassembly (like the DoThumbDisassemble
        script); "auto" keeps the current context, except that an address with bit 0 set is
        taken as Thumb and the bit is removed (also done for mode "thumb"; "arm" refuses an odd
        address). On other processors `mode` is ignored (mode_applied false, with a note).
        If an instruction already starts at the address nothing changes and instructions_created
        is 0 (CONFLICT if it was decoded in another mode than asked). Returns the address used,
        instructions_created and the first 64 instructions."""
        if length is not None and length < 1:
            raise ToolError("[INVALID_PARAMETER] length must be at least 1")
        return post("disassemble_at", address=address, mode=mode, length=length)

    @write_tool
    def set_register_value(register: str, start: str, end: str, value: str) -> Result:
        """Set a register (typically a context register such as ARM's TMode, 0 = ARM and
        1 = Thumb) to a value over the address range [start, end] (inclusive; both in memory).
        `value` is a decimal or 0x-prefixed integer that must fit the register. It only records
        the context: existing instructions are not decoded again. Use it before disassemble_at
        or create_function to fix the mode of a region. Returns the value read back and the
        previous value at `start`. Fails with NOT_FOUND for an unknown register."""
        return post("set_register_value", register=register, start=start, end=end, value=value)

    @write_tool
    def set_comment(address: str, type: CommentKind, text: str) -> Result:
        """Set the comment of one type at an address in memory: pre (above the instruction, shown
        in the decompiler), post (below), eol (end of line), plate (header block) or repeatable
        (also shown at references). An empty text clears it. set_decompiler_comment and
        set_disassembly_comment are shortcuts for pre and eol; get_comments reads all five."""
        return post("set_comment", address=address, type=type, text=text)

    @write_tool
    def create_label(address: str, name: str, namespace: str | None = None) -> Result:
        """Create a user-defined label at an address in memory, optionally inside a namespace
        ("A::B"; missing namespaces are created). An address can carry several labels. Fails with
        NAME_CONFLICT if that label already exists at that address and namespace. To rename an
        existing label or data use rename_data."""
        return post("create_label", address=address, name=name, namespace=namespace)

    @write_tool
    def delete_label(address: str, name: str) -> Result:
        """Delete the label called `name` (simple or qualified) at an address. Only labels: a
        function's own symbol is refused (INVALID_PARAMETER) and an unknown name is NOT_FOUND.
        With the same name in several namespaces at that address, give the qualified name
        (AMBIGUOUS_NAME otherwise)."""
        return post("delete_label", address=address, name=name)

    @write_tool
    def set_function_attributes(
        address: str,
        no_return: bool | None = None,
        inline: bool | None = None,
        calling_convention: str | None = None,
        tags_add: list[str] | None = None,
        tags_remove: list[str] | None = None,
    ) -> Result:
        """Change attributes of the function at or containing an address; only the ones you give
        are modified (at least one is required). no_return: the function never returns (the
        decompiler and flow analysis then stop after calls to it). inline: mark it as inline.
        calling_convention: a name from the program's compiler spec, "default" or "unknown"
        (INVALID_PARAMETER lists the valid ones). tags_add / tags_remove: function tags (up to 32
        per call, 1 to 64 characters, no comma). get_function_by_address shows the result
        (no_return, inline, tags, calling_convention); this tool returns them with `changes`,
        the list of what actually changed."""
        return post(
            "set_function_attributes",
            address=address,
            no_return=no_return,
            inline=inline,
            calling_convention=calling_convention,
            tags_add=json.dumps(tags_add) if tags_add is not None else None,
            tags_remove=json.dumps(tags_remove) if tags_remove is not None else None,
        )

    @write_tool
    def add_reference(
        from_address: str, to_address: str, ref_type: str, operand_index: int = 0
    ) -> Result:
        """Add a user-defined memory reference from an instruction or data address (in memory,
        at the start of its code unit) to any address (the target does not need to be mapped, e.g.
        a peripheral register). ref_type is a Ghidra reference type name such as
        UNCONDITIONAL_CALL, UNCONDITIONAL_JUMP, COMPUTED_CALL, DATA, READ, WRITE, READ_WRITE
        (INVALID_PARAMETER lists them all). operand_index is the operand number, or -1 for the
        mnemonic. Adding the same reference twice does nothing (created false); the same
        from/to/operand with another type is a CONFLICT (remove it first). Useful to resolve
        indirect calls and jump tables by hand. The parameters are named from_address and
        to_address because `from` is a Python keyword."""
        return post("add_reference", from_address=from_address, to_address=to_address,
                    ref_type=ref_type, operand_index=operand_index)

    @write_tool
    def remove_reference(from_address: str, to_address: str, operand_index: int = 0) -> Result:
        """Remove the memory reference identified by from_address, to_address and operand_index
        (-1 for the mnemonic), whoever created it (analysis references included). NOT_FOUND if
        it does not exist. List what exists with get_xrefs_from."""
        return post("remove_reference", from_address=from_address, to_address=to_address,
                    operand_index=operand_index)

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

    tools_re2.register_write_tools(write_tool, post)

    return mcp


def _register_headless_tools(mcp: FastMCP, backend, session, read_only: bool) -> None:
    from ghidra_mcp.headless import HeadlessError

    def check_allowed(binary: Path) -> None:
        roots = session.open_roots
        if roots and not any(binary.is_relative_to(root) for root in roots):
            allowed = ", ".join(str(root) for root in roots)
            raise ToolError(f"{binary} is outside the allowed directories: {allowed}")

    async def wait_for(wait_seconds: float, ctx: Context | None = None) -> Result:
        # Async so that the event loop stays free (other requests, progress notifications) while
        # the load runs; the wait itself is a short blocking call in a worker thread.
        reporter = ProgressReporter(ctx)
        deadline = time.monotonic() + max(0.0, min(wait_seconds, 600.0))
        while True:
            remaining = deadline - time.monotonic()
            timeout = max(0.0, min(remaining, WAIT_POLL))
            if await anyio.to_thread.run_sync(backend.wait_ready, timeout):
                break
            if remaining <= 0:
                break
            if reporter.active:
                await reporter.report(session.describe())
        info = session.describe()
        if info["status"] == "failed":
            raise ToolError(f"Opening {info['binary']} failed: {info['error']}")
        if info["status"] != "ready":
            info["hint"] = "Still loading/analyzing; call ghidra_status later."
        else:
            await reporter.report(info, force=True)
        return info

    if session.dynamic:

        async def open_binary(
            path: str,
            analyze: bool = True,
            wait_seconds: float = 120,
            language: str | None = None,
            compiler: str | None = None,
            ctx: Context | None = None,
        ) -> Result:
            """Open a binary (EXE, DLL, SO, ELF, firmware...) in headless Ghidra: imports it into
            its own project (kept between runs when the server has --projects-root) and
            auto-analyzes it. Closes and saves the previously open binary. Waits up to
            wait_seconds for analysis, then returns the status ("ready", or still
            "importing"/"analyzing": poll ghidra_status) with a `progress` object (see
            ghidra_status). While it waits, a client that sent a progressToken receives MCP
            progress notifications about once a second. language and compiler (e.g.
            "x86:LE:64:default", "windows") are only needed for raw binaries."""
            binary = Path(path).expanduser()
            if not binary.is_absolute():
                raise ToolError(f"Pass an absolute path, got: {path}")
            binary = binary.resolve()
            if not binary.is_file():
                raise ToolError(f"File not found: {binary}")
            check_allowed(binary)
            session.request_open(session.options_for(binary, analyze, language, compiler))
            return await wait_for(wait_seconds, ctx)

        # Writes project files and replaces the open program, but destroys nothing.
        _register(mcp, open_binary, read_only=False, destructive=False, idempotent=True)

    async def ghidra_status(wait_seconds: float = 0, ctx: Context | None = None) -> Result:
        """Which binary is open and whether it is ready: `status` is "no program", "queued",
        "opening project", "importing", "analyzing", "saving", "ready" or "failed". Optionally
        waits up to wait_seconds for the current load to finish (a client that sent a
        progressToken then receives MCP progress notifications about once a second).

        `progress` says how far the load is: `phase` (the status), `step` and `steps` (the
        position among the fixed steps "opening project", "importing", "analyzing", "saving";
        step is 0 when nothing is loading and equals steps once ready; a step that does not
        apply, such as importing a file already in the project, is skipped but keeps its rank)
        and, for what Ghidra is doing inside the current step, `message` (the current task, e.g.
        the name of the analyzer), `current`, `maximum` and `percent`. Those four come from
        Ghidra's own task monitor and are null when it reports nothing: percent is null when
        the maximum is unknown (0) or the task is indeterminate, and everything is null while
        opening the project. The number of analyzers is not known in advance, so there is no
        overall percentage: current and maximum restart from 0 for each analyzer and `message`
        says which one it is. An analyzer that reports no maximum may briefly show the previous
        one's. The values are read while Ghidra keeps working and may be a little out of step."""
        if wait_seconds > 0:
            return await wait_for(wait_seconds, ctx)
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
