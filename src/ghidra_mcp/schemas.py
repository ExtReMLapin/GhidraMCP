"""The JSON shape of what each tool returns, published as the tool's `outputSchema`.

The Java backend answers with Gson-serialized records (see Model.java): every field of a record is
always present, `null` when it has no value, with snake_case names. Each class below is one such
shape; `Page[T]` is the paginated list wrapper shared by the listing tools. A field typed
`X | None` is nullable; a field with a default (`= None`) may be missing from the answer.

The classes are only used to generate JSON Schemas (see `output_schema`); nothing here validates
or rewrites a response at run time, so the answers are exactly what the backend sent. They allow
extra properties, so a newer backend that adds a field does not break older clients.

Fields are nullable wherever Ghidra can hand back no value (a missing comment, label, namespace,
function...) rather than only where it was seen to: a schema that is too strict would turn a good
answer into a tool error.
"""

from __future__ import annotations

from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class Shape(BaseModel):
    """Base of every response shape: unknown extra properties are allowed."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)


# ---- shared pieces ------------------------------------------------------------------------------


class Page(Shape, Generic[T]):
    """One page of a list: `items` of the window [offset, offset + limit) out of `total`."""

    items: list[T]
    offset: int = Field(description="Index of the first item of this page.")
    limit: int = Field(description="Page size that was applied (the backend may clamp it).")
    total: int = Field(description="Number of items in the whole list.")
    has_more: bool = Field(description="True when another page follows (offset + len(items) < total).")


class FunctionRef(Shape):
    """A function by name (qualified with its namespace) and entry address."""

    name: str
    address: str


class MemoryGap(Shape):
    start: str
    end: str
    reason: str


# ---- program and listings -----------------------------------------------------------------------


class ProgramInfo(Shape):
    name: str
    project_path: str | None = Field(description="Path in the Ghidra project; null if not in one.")
    executable_path: str | None
    executable_format: str | None
    language_id: str
    compiler_spec: str
    processor: str
    endian: str = Field(description='"big" or "little".')
    pointer_size: int
    image_base: str | None
    min_address: str | None
    max_address: str | None
    memory_size: int
    function_count: int
    external_function_count: int
    entry_points: list[str]
    md5: str | None
    sha256: str | None


class Segment(Shape):
    name: str
    start: str
    end: str
    size: int
    permissions: str = Field(description='Three characters: "r" or "-", "w" or "-", "x" or "-".')
    initialized: bool


class SymbolRef(Shape):
    """An import or export: the name can be null for an unnamed entry point."""

    name: str | None
    address: str | None
    namespace: str | None


class DataItem(Shape):
    address: str
    label: str | None
    type: str
    value: str | None


class StringItem(Shape):
    address: str
    value: str
    type: str
    length: int


class SymbolInfo(Shape):
    name: str
    address: str | None
    namespace: str = Field(description='Qualified namespace, "Global" for the global one.')
    type: str
    source: str = Field(description="USER_DEFINED, IMPORTED, ANALYSIS or DEFAULT.")
    primary: bool
    external: bool


# ---- functions, code ----------------------------------------------------------------------------


class FunctionInfo(Shape):
    name: str
    address: str
    signature: str | None
    namespace: str | None
    body_start: str | None
    body_end: str | None
    body_size: int
    calling_convention: str | None
    is_thunk: bool
    is_external: bool
    no_return: bool
    inline: bool
    tags: list[str]


class Decompilation(Shape):
    function: FunctionRef
    code: str
    truncated: bool = Field(description="True when the C code was cut at the size limit.")


class InstructionLine(Shape):
    address: str
    bytes: str
    instruction: str
    comment: str | None = Field(description="End-of-line comment.")


class CodeLine(Shape):
    address: str
    kind: str = Field(description='"instruction", "data" or "undefined".')
    length: int
    bytes: str = Field(description='Lowercase hex without spaces, "??" for unreadable bytes.')
    instruction: str
    comment: str | None


class Disassembled(Shape):
    address: str = Field(description="The address used (bit 0 removed for Thumb).")
    mode: str
    mode_applied: bool
    note: str | None
    instructions_created: int
    instructions: list[InstructionLine]
    truncated: bool


class FunctionCreated(Shape):
    function: FunctionInfo
    instructions_created: int


class Comments(Shape):
    address: str
    pre: str | None
    post: str | None
    eol: str | None
    plate: str | None
    repeatable: str | None


class VariableInfo(Shape):
    name: str
    type: str | None
    size: int
    kind: str = Field(description='"parameter" or "local".')
    index: int | None = Field(description="Parameter position; null for locals.")
    storage: str | None
    stack_offset: int | None
    register_: str | None = Field(alias="register")


class FunctionVariables(Shape):
    function: FunctionRef
    variables: list[VariableInfo]
    truncated: bool


class JumpCase(Shape):
    address: str | None
    value: int | None = Field(description="Case value; null for the default target or when unknown.")


class LoadTableInfo(Shape):
    address: str | None
    size: int
    count: int


class JumpTableInfo(Shape):
    switch_address: str | None
    case_count: int
    cases: list[JumpCase]
    load_tables: list[LoadTableInfo]
    truncated: bool


class JumpTables(Shape):
    function: FunctionRef
    tables: list[JumpTableInfo]


# ---- references and call graphs -----------------------------------------------------------------


class XrefTo(Shape):
    from_: str = Field(alias="from", description="Address the reference comes from.")
    type: str
    from_function: FunctionRef | None


class XrefFrom(Shape):
    to: str
    type: str
    to_function: FunctionRef | None
    to_label: str | None


class Caller(Shape):
    call_site: str
    caller: FunctionRef | None
    ref_type: str
    direct: bool


class Callee(Shape):
    call_site: str
    target: str | None = Field(description="Null for a call the backend could not resolve.")
    name: str | None
    ref_type: str
    direct: bool
    external: bool


class FunctionCalls(Shape):
    function: FunctionRef
    callers: Page[Caller] | None = Field(description='Null when direction is "callees".')
    callees: Page[Callee] | None = Field(description='Null when direction is "callers".')


class CallGraphNode(Shape):
    name: str
    address: str
    depth: int
    external: bool
    thunk: bool


class CallGraphEdge(Shape):
    from_: str = Field(alias="from")
    to: str
    cycle: bool = Field(description="True on the edge that closes a cycle.")


class CallGraph(Shape):
    root: FunctionRef
    direction: str
    depth: int
    max_nodes: int
    nodes: list[CallGraphNode]
    edges: list[CallGraphEdge]
    cycles: int
    truncated: bool = Field(description="True when max_nodes cut the graph.")
    depth_limited: bool = Field(description="True when nodes at the last level have unfollowed neighbors.")


class ReferenceInfo(Shape):
    from_: str = Field(alias="from")
    to: str
    type: str
    operand_index: int
    source: str
    primary: bool


class ReferenceAdded(Shape):
    reference: ReferenceInfo
    created: bool


# ---- memory -------------------------------------------------------------------------------------


class MemoryRead(Shape):
    address: str
    length: int
    hex: str
    ascii: str
    gaps: list[MemoryGap]


class BytesRead(Shape):
    address: str
    length: int
    bytes: str
    gaps: list[MemoryGap]


class EmulatedStack(Shape):
    start: str
    end: str
    initial_sp: str


class EmulatedMemory(Shape):
    address: str
    length: int
    bytes: str | None = None
    ascii: str | None = None
    error: str | None = Field(default=None, description="Why the range could not be read, else null.")


class SkippedCall(Shape):
    address: str
    function: str | None = None


class Emulation(Shape):
    """Result of `emulate_function`: why it stopped and the state it ended in."""

    stop_reason: str
    stop_address: str | None = None
    detail: str | None = None
    external_function: str | None = None
    steps: int
    final_pc: str | None = None
    returned: bool
    elapsed_ms: int
    entry: str
    mode: str | None = Field(default=None, description='"thumb" or "arm" on ARM, else null.')
    stack: EmulatedStack
    return_address: str
    registers: dict[str, str]
    memory: list[EmulatedMemory]
    skipped_call_count: int | None = None
    skipped_calls: list[SkippedCall] | None = None
    trace: list[str] | None = None
    trace_truncated: bool | None = None
    notes: list[str]


class ByteMatch(Shape):
    address: str
    bytes: str
    function: FunctionRef | None


class ByteMatches(Page[ByteMatch]):
    truncated: bool = Field(
        description="True when the search stopped at its match limit: `total` is then a lower bound."
    )


class BytesWritten(Shape):
    address: str
    length: int
    old_bytes: str
    new_bytes: str
    instructions_cleared: int
    redisassembled: bool


# ---- data types ---------------------------------------------------------------------------------


class DataTypeRef(Shape):
    name: str
    path: str
    kind: str
    size: int


class FieldInfo(Shape):
    ordinal: int
    offset: int
    length: int
    name: str
    type: str
    comment: str | None
    bit_size: int | None
    bit_offset: int | None


class EnumValue(Shape):
    name: str
    value: int
    comment: str | None


class DataTypeInfo(Shape):
    name: str
    path: str
    kind: str
    size: int
    alignment: int
    packing_enabled: bool | None = Field(description="Structs and unions only.")
    description: str | None
    fields: list[FieldInfo] | None = Field(description="Structs and unions only.")
    values: list[EnumValue] | None = Field(description="Enums only.")
    base_type: str | None = Field(description="Typedefs, pointers and arrays.")
    prototype: str | None = Field(description="Function definitions only.")
    c_declaration: str | None
    truncated: bool


class DataTypeWritten(Shape):
    action: str
    data_type: DataTypeInfo


class DataTypesDefined(Shape):
    created: list[DataTypeRef]
    replaced: list[DataTypeRef]
    kept: list[DataTypeRef]


class DataTypeRenamed(Shape):
    old_path: str
    data_type: DataTypeRef


class DataApplied(Shape):
    address: str
    type: str
    length: int
    label: str | None


# ---- modifications ------------------------------------------------------------------------------


class Renamed(Shape):
    address: str
    old_name: str | None
    new_name: str


class CommentSet(Shape):
    address: str
    comment_type: str
    comment: str | None = Field(description="Null when the comment was cleared.")


class PrototypeSet(Shape):
    function: FunctionRef
    signature: str | None


class VariableTypeSet(Shape):
    function: FunctionRef
    variable: str
    old_type: str | None
    new_type: str | None


class RegisterSet(Shape):
    register_: str = Field(alias="register")
    start: str
    end: str
    value: str | None
    previous_value: str | None


class LabelCreated(Shape):
    symbol: SymbolInfo
    namespace_created: bool


class LabelDeleted(Shape):
    address: str
    name: str
    namespace: str | None


class AttributesSet(Shape):
    function: FunctionRef
    no_return: bool
    inline: bool
    calling_convention: str | None
    tags: list[str]
    changes: list[str] = Field(description="What actually changed.")


class CurrentAddress(Shape):
    address: str | None


# ---- undo, memory map, code search, annotations, assembler, analysis ---------------------------------


class UndoStatus(Shape):
    """The undo/redo stack; the name lists start with the step the next undo/redo applies to."""

    can_undo: bool
    can_redo: bool
    undo_name: str | None = Field(description="Next step to undo; null when the stack is empty.")
    redo_name: str | None = Field(description="Next step to redo; null when nothing can be redone.")
    undo_names: list[str] = Field(description="Step names, most recent first (up to 50).")
    undo_truncated: bool = Field(description="True when more undo steps exist than listed.")
    redo_names: list[str]
    redo_truncated: bool


class UndoResult(Shape):
    """Answer of `undo` and `redo`: the steps applied, in the order they were applied."""

    action: str = Field(description='"undo" or "redo".')
    count: int
    steps: list[str]
    status: UndoStatus


class BlockInfo(Shape):
    name: str
    start: str
    end: str
    size: int
    permissions: str = Field(description='Three characters: "r" or "-", "w" or "-", "x" or "-".')
    initialized: bool
    is_volatile: bool


class BlockPermissionsSet(Shape):
    name: str
    start: str
    end: str
    previous_permissions: str
    permissions: str
    previous_volatile: bool
    is_volatile: bool
    changed: bool = Field(description="False when the call changed nothing.")


class ImageBaseSet(Shape):
    previous_image_base: str
    image_base: str
    delta: str = Field(description='Signed hex difference between the new and old base ("0x0" if unchanged).')
    changed: bool


class RelocationInfo(Shape):
    address: str
    type: int = Field(description="Processor specific relocation type number.")
    status: str = Field(description="APPLIED, UNSUPPORTED...")
    values: list[str] = Field(description="Hex values (up to 16).")
    bytes: str | None = Field(description="Original bytes when the loader kept them.")
    length: int
    symbol_name: str | None


class EntryPointInfo(Shape):
    address: str
    name: str | None
    namespace: str | None = Field(description="Null for the global namespace.")
    symbol_type: str | None
    is_function: bool
    source: str | None = Field(description="Symbol source: USER_DEFINED, IMPORTED, ANALYSIS or DEFAULT.")


class InstructionMatch(Shape):
    address: str
    mnemonic: str
    instruction: str
    bytes: str
    function: FunctionRef | None = Field(description="Containing function, null outside any.")


class InstructionMatches(Page[InstructionMatch]):
    truncated: bool = Field(
        description="True when the search stopped early: `total` is then a lower bound."
    )
    stopped_by: str | None = Field(
        description='"match_limit", "scan_limit" or "time_limit" when truncated, else null.'
    )
    scanned: int = Field(description="Number of instructions examined.")


class PcodeOp(Shape):
    """One p-code operation; varnodes read "RAX:8", "const:0x1:4", "unique:0x1000:8", "ram:0x401000:4"."""

    address: str = Field(description="Address of the instruction it comes from.")
    op: str = Field(description="Opcode: COPY, INT_ADD, LOAD, CBRANCH...")
    output: str | None = Field(description="Null for operations without output (STORE, branches).")
    inputs: list[str | None]


class PcodeBlock(Shape):
    index: int
    start: str
    stop: str
    in_: list[int] = Field(alias="in", description="Indexes of the predecessor blocks.")
    out: list[int] = Field(description="Indexes of the successor blocks.")
    ops: list[PcodeOp]


class Pcode(Shape):
    """Answer of `get_pcode`: level "raw" fills address, instruction, length and ops; level "high"
    fills function, op_count and blocks."""

    level: str = Field(description='"raw" or "high".')
    truncated: bool
    address: str | None = Field(default=None, description="Raw level: the instruction's address.")
    instruction: str | None = Field(default=None, description="Raw level: the instruction text.")
    length: int | None = Field(default=None, description="Raw level: the instruction length in bytes.")
    ops: list[PcodeOp] | None = Field(default=None, description="Raw level only.")
    function: FunctionRef | None = Field(default=None, description="High level only.")
    op_count: int | None = Field(default=None, description="High level: operations listed, all blocks.")
    blocks: list[PcodeBlock] | None = Field(default=None, description="High level only.")


class BookmarkInfo(Shape):
    address: str
    type: str = Field(description="Note, Info, Warning, Error, Analysis or a program-defined type.")
    category: str = Field(description='Free text; "" for none.')
    comment: str | None


class BookmarkSet(Shape):
    bookmark: BookmarkInfo
    created: bool = Field(description="False when it replaced the comment of an existing bookmark.")
    previous_comment: str | None


class EquateRefInfo(Shape):
    address: str
    operand_index: int


class EquateInfo(Shape):
    name: str
    value: int
    value_hex: str = Field(description='Same value in hex, sign kept ("-0x10").')
    reference_count: int
    references: list[EquateRefInfo] = Field(description="Up to 32 references.")
    references_truncated: bool


class EquateSet(Shape):
    address: str
    operand_index: int
    name: str
    value: int
    value_hex: str
    equate_created: bool
    reference_created: bool = Field(description="False when the same equate was already applied.")
    replaced_equate: str | None = Field(description="Name of the equate this one replaced, if any.")
    reference_count: int


class EquateCleared(Shape):
    address: str
    operand_index: int
    removed: list[str] = Field(description="Names of the equates removed from the operand.")
    equates_deleted: list[str] = Field(description="Those that were left without reference and deleted.")


class Assembled(Shape):
    """Answer of `assemble_at`; with dry_run nothing was written (`written` false)."""

    address: str
    instruction: str = Field(description="The text as given.")
    assembled_as: str = Field(description="The text the assembler accepted (as written, upper or lower case).")
    bytes: str = Field(description="Assembled bytes, hex separated by spaces.")
    length: int
    dry_run: bool
    written: bool
    old_bytes: str | None = Field(description="Bytes at the address over the same length, null if unreadable.")
    old_instruction: str | None = Field(description="Instruction decoded there before, if any.")
    old_instruction_length: int | None
    instructions_cleared: int
    redisassembled: bool
    mode: str = Field(description='"thumb", "arm" or "auto".')
    mode_applied: bool
    note: str | None


class Reanalyzed(Shape):
    start: str | None = Field(description="First address of the range; null for the whole program.")
    end: str | None
    background: bool = Field(description="True in the GUI, where analysis is only scheduled.")
    completed: bool
    timed_out: bool
    elapsed_millis: int
    functions_before: int
    functions_after: int
    log: str | None = Field(description="Analysis log (first 4000 characters); null in the GUI.")
    log_truncated: bool


# ---- headless -----------------------------------------------------------------------------------


class Progress(Shape):
    """How far a headless load is; see the ghidra_status tool."""

    phase: str = Field(description="The status.")
    step: int = Field(description="Rank of the current step among `steps` (0: nothing is loading).")
    steps: int = Field(description="Number of fixed steps of a load.")
    message: str | None = Field(description="What Ghidra reports it is doing in this step.")
    current: int | None
    maximum: int | None
    percent: float | None = Field(description="Of the task in `message`, not of the whole load.")
    analyzer: str | None = Field(description="The analyzer that started last (analyzing only).")
    analyzers_started: int | None = Field(
        description="Distinct analyzers started so far; a gauge, not a percentage: some run again."
    )
    analyzers_enabled: int | None = Field(
        description="Analyzers enabled for this program; not all of them necessarily run."
    )
    address: str | None = Field(
        description="Last address mentioned by Ghidra's messages since the current analyzer "
        "started; null when it names none."
    )


class HeadlessStatus(Shape):
    binary: str | None
    status: str
    error: str | None
    project_dir: str | None
    project_name: str | None
    temporary_project: bool
    progress: Progress | None = None
    hint: str | None = None


class SaveResult(Shape):
    program: str
    saved: bool


# ---- tool -> shape ------------------------------------------------------------------------------

OUTPUT_SHAPES: dict[str, Any] = {
    # program and listings
    "get_program_info": ProgramInfo,
    "list_functions": Page[FunctionRef],
    "search_functions_by_name": Page[FunctionRef],
    "list_classes": Page[str],
    "list_namespaces": Page[str],
    "list_segments": Page[Segment],
    "list_imports": Page[SymbolRef],
    "list_exports": Page[SymbolRef],
    "list_data_items": Page[DataItem],
    "list_strings": Page[StringItem],
    "list_symbols": Page[SymbolInfo],
    "list_data_type_categories": Page[str],
    "list_data_types": Page[DataTypeRef],
    # functions and code
    "get_function_by_address": FunctionInfo,
    "get_current_function": FunctionInfo,
    "get_current_address": CurrentAddress,
    "decompile_function": Decompilation,
    "decompile_function_by_address": Decompilation,
    "disassemble_function": Page[InstructionLine],
    "disassemble_range": Page[CodeLine],
    "get_function_variables": FunctionVariables,
    "list_jump_tables": JumpTables,
    "get_comments": Comments,
    # references
    "get_xrefs_to": Page[XrefTo],
    "get_function_xrefs": Page[XrefTo],
    "get_xrefs_from": Page[XrefFrom],
    "get_function_calls": FunctionCalls,
    "get_call_graph": CallGraph,
    # memory
    "read_memory": MemoryRead,
    "get_bytes": BytesRead,
    "search_bytes": ByteMatches,
    "write_bytes": BytesWritten,
    "emulate_function": Emulation,
    # data types
    "get_data_type": DataTypeInfo,
    "define_c_types": DataTypesDefined,
    "create_struct": DataTypeWritten,
    "create_union": DataTypeWritten,
    "create_enum": DataTypeWritten,
    "create_typedef": DataTypeWritten,
    "create_function_definition": DataTypeWritten,
    "add_struct_field": DataTypeInfo,
    "update_struct_field": DataTypeInfo,
    "delete_struct_field": DataTypeInfo,
    "set_enum_value": DataTypeInfo,
    "delete_enum_value": DataTypeInfo,
    "rename_data_type": DataTypeRenamed,
    "delete_data_type": DataTypeRef,
    "apply_data_type": DataApplied,
    # modifications
    "rename_function_by_address": Renamed,
    "rename_function": Renamed,
    "rename_data": Renamed,
    "rename_variable": Renamed,
    "set_function_prototype": PrototypeSet,
    "set_local_variable_type": VariableTypeSet,
    "set_decompiler_comment": CommentSet,
    "set_disassembly_comment": CommentSet,
    "set_comment": CommentSet,
    "create_function": FunctionCreated,
    "disassemble_at": Disassembled,
    "set_register_value": RegisterSet,
    "create_label": LabelCreated,
    "delete_label": LabelDeleted,
    "set_function_attributes": AttributesSet,
    "add_reference": ReferenceAdded,
    "remove_reference": ReferenceInfo,
    # undo, memory map, code search, annotations, assembler, analysis
    "undo": UndoResult,
    "redo": UndoResult,
    "undo_status": UndoStatus,
    "create_memory_block": BlockInfo,
    "set_block_permissions": BlockPermissionsSet,
    "set_image_base": ImageBaseSet,
    "list_relocations": Page[RelocationInfo],
    "list_entry_points": Page[EntryPointInfo],
    "search_instructions": InstructionMatches,
    "get_pcode": Pcode,
    "list_bookmarks": Page[BookmarkInfo],
    "set_bookmark": BookmarkSet,
    "delete_bookmark": BookmarkInfo,
    "list_equates": Page[EquateInfo],
    "set_equate": EquateSet,
    "clear_equate": EquateCleared,
    "assemble_at": Assembled,
    "reanalyze": Reanalyzed,
    # headless
    "open_binary": HeadlessStatus,
    "ghidra_status": HeadlessStatus,
    "save_program": SaveResult,
}

# Tools whose Python return type already gives a real schema (a bare list is wrapped by FastMCP
# as {"result": [...]}); they keep it.
OWN_SCHEMA_TOOLS = frozenset({"list_methods"})


def _inline_refs(node: Any, defs: dict[str, Any]) -> Any:
    """Replaces every {"$ref": "#/$defs/X"} by the definition, so the schema is self-contained
    (the shapes are not recursive)."""
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            merged = {k: v for k, v in node.items() if k != "$ref"}
            return {**_inline_refs(defs[ref.split("/")[-1]], defs), **_inline_refs(merged, defs)}
        return {k: _inline_refs(v, defs) for k, v in node.items() if k != "$defs"}
    if isinstance(node, list):
        return [_inline_refs(v, defs) for v in node]
    return node


def _drop_titles(node: Any) -> Any:
    """Removes the generated "title" of schemas (class and field names say nothing more)."""
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if key == "properties" and isinstance(value, dict):
                out[key] = {name: _drop_titles(sub) for name, sub in value.items()}
            elif key == "title" and isinstance(value, str):
                continue
            else:
                out[key] = _drop_titles(value)
        return out
    if isinstance(node, list):
        return [_drop_titles(v) for v in node]
    return node


def output_schema(shape: Any) -> dict[str, Any]:
    """The JSON Schema of a shape: an object schema without $ref, $defs or generated titles.

    Everything is an object so that clients can use it as structuredContent's schema."""
    raw = shape.model_json_schema(by_alias=True)
    schema = _drop_titles(_inline_refs(raw, raw.get("$defs", {})))
    schema.setdefault("type", "object")
    return schema


def output_schema_for(tool_name: str) -> dict[str, Any] | None:
    shape = OUTPUT_SHAPES.get(tool_name)
    return output_schema(shape) if shape is not None else None
