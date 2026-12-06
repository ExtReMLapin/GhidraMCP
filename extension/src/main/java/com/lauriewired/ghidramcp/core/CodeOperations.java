package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.functionAt;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.hexBytes;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.ref;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.str;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.lauriewired.ghidramcp.core.GhidraAnalysisService.WriteExecutor;
import com.lauriewired.ghidramcp.core.Model.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.RefTypeFactory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.task.TaskMonitor;

/**
 * Reverse-engineering helpers that complete {@link GhidraAnalysisService}: disassembly with an
 * explicit ARM/Thumb mode, register context, comments of every type, symbols and labels, function
 * attributes, memory references, call graphs, and decompiler-based variable and jump table views.
 */
public class CodeOperations {

	public static final int MAX_DISASSEMBLE_LENGTH = 65_536;
	/** Instructions listed in a disassemble_at result (the rest is only counted). */
	public static final int MAX_DISASSEMBLED_PREVIEW = 64;
	public static final int MAX_CALL_GRAPH_DEPTH = 10;
	public static final int MAX_CALL_GRAPH_NODES = 1000;
	public static final int MAX_VARIABLES = 1000;
	public static final int MAX_JUMP_TABLES = 100;
	public static final int MAX_JUMP_TABLE_CASES = 1024;
	public static final int MAX_TAGS_PER_CALL = 32;
	public static final int MAX_TAG_LENGTH = 64;

	private static final String TMODE = "TMode";

	/** Instruction set selection for disassembly of languages with ARM/Thumb switching. */
	public enum Mode {
		THUMB, ARM, AUTO;

		public static Mode parse(String value) {
			if (value == null || value.isBlank()) {
				return AUTO;
			}
			try {
				return valueOf(value.trim().toUpperCase(Locale.ROOT));
			}
			catch (IllegalArgumentException e) {
				throw McpException.invalidParameter(
					"mode must be thumb, arm, or auto (got '" + value + "')");
			}
		}

		String lower() {
			return name().toLowerCase(Locale.ROOT);
		}
	}

	/**
	 * How to disassemble at {@code address} (which may differ from the requested one: bit 0 of a
	 * Thumb address is removed). {@code context} is the initial register context to apply, or null.
	 */
	record ModeSetup(Address address, RegisterValue context, boolean applied, String note) {
	}

	private final Transactions transactions;

	public CodeOperations(WriteExecutor writeExecutor) {
		this.transactions = new Transactions(writeExecutor);
	}

	// ------------------------------------------------------------------------------------------
	// Disassembly and register context
	// ------------------------------------------------------------------------------------------

	/**
	 * Works out the register context for a disassembly mode. On languages without a {@code TMode}
	 * register (everything but ARM) the mode is ignored and says so in {@code note}. Thumb code
	 * addresses often have bit 0 set (interworking pointers): it is removed. An odd address cannot
	 * be ARM code.
	 */
	static ModeSetup prepareMode(Program program, Mode mode, Address addr) {
		Register tmode = program.getProgramContext().getRegister(TMODE);
		if (tmode == null) {
			String note = mode == Mode.AUTO ? null : "Language " + program.getLanguageID() +
				" has no " + TMODE + " register: mode '" + mode.lower() + "' was ignored";
			return new ModeSetup(addr, null, false, note);
		}
		boolean odd = (addr.getOffset() & 1L) != 0;
		switch (mode) {
			case ARM:
				if (odd) {
					throw McpException.invalidParameter("ARM instructions are 4-byte aligned but " +
						addr + " is odd; use mode thumb (or auto) for an address with bit 0 set");
				}
				return new ModeSetup(addr, new RegisterValue(tmode, BigInteger.ZERO), true, null);
			case THUMB:
				return new ModeSetup(odd ? addr.subtract(1) : addr,
					new RegisterValue(tmode, BigInteger.ONE), true,
					odd ? "Bit 0 of the address was removed (Thumb): using " + addr.subtract(1)
							: null);
			default:
				if (odd) {
					return new ModeSetup(addr.subtract(1), new RegisterValue(tmode, BigInteger.ONE),
						true, "Bit 0 of the address is set: disassembled as Thumb at " +
							addr.subtract(1));
				}
				return new ModeSetup(addr, null, true, null);
		}
	}

	/**
	 * Disassembles at an address (following the control flow), or over [address, address+length)
	 * without leaving that range. {@code mode} selects Thumb or ARM on ARM languages and is
	 * ignored elsewhere. If an instruction already starts at the address nothing is changed
	 * (CONFLICT if it was decoded in another mode than the one asked for). Never starts
	 * auto-analysis. All or nothing.
	 */
	public Disassembled disassembleAt(Program program, String address, String modeText,
			Integer length, TaskMonitor monitor) {
		Mode mode = Mode.parse(modeText);
		Address given = parseAddress(program, address);
		if (length != null && (length < 1 || length > MAX_DISASSEMBLE_LENGTH)) {
			throw McpException.invalidParameter("length must be between 1 and " +
				MAX_DISASSEMBLE_LENGTH + " (got " + length + ")");
		}
		ModeSetup setup = prepareMode(program, mode, given);
		Address addr = setup.address();
		boolean needs = GhidraAnalysisService.checkDisassemblable(program, addr, true);
		Listing listing = program.getListing();
		ProgramContext ctx = program.getProgramContext();
		if (!needs) {
			if (setup.context() != null) {
				Register tmode = setup.context().getRegister();
				BigInteger have = ctx.getValue(tmode, addr, false);
				BigInteger want = setup.context().getUnsignedValue();
				if ((have == null ? BigInteger.ZERO : have).compareTo(want) != 0) {
					throw McpException.mismatch("An instruction already exists at " + addr +
						" and was decoded with " + TMODE + "=" + (have == null ? 0 : have) +
						", not " + want + "; nothing was changed");
				}
			}
			return new Disassembled(str(addr), mode.lower(), setup.applied(), setup.note(), 0,
				List.of(), false);
		}
		AddressSet seeds = new AddressSet(addr);
		AddressSet restrict = null;
		if (length != null) {
			MemoryBlock block = program.getMemory().getBlock(addr);
			Address last;
			try {
				last = addr.addNoWrap(length - 1L);
			}
			catch (AddressOverflowException e) {
				throw McpException.invalidParameter(
					"address + length goes past the end of the address space");
			}
			if (last.compareTo(block.getEnd()) > 0) {
				last = block.getEnd();
			}
			seeds = new AddressSet(addr, last);
			restrict = seeds;
		}
		AddressSet startSet = seeds;
		AddressSet restricted = restrict;
		return transactions.write(program, "Disassemble", () -> {
			DisassembleCommand cmd = new DisassembleCommand(startSet, restricted, true);
			cmd.enableCodeAnalysis(false);
			if (setup.context() != null) {
				cmd.setInitialContext(setup.context());
			}
			boolean done = cmd.applyTo(program, monitor);
			if (!done || listing.getInstructionAt(addr) == null) {
				String why = cmd.getStatusMsg();
				throw McpException.disassemblyFailed("Could not disassemble at " + addr +
					(why != null && !why.isBlank() ? ": " + why : ": no valid instruction"));
			}
			List<InstructionLine> lines = new ArrayList<>();
			int total = 0;
			for (Instruction ins : listing.getInstructions(cmd.getDisassembledAddressSet(), true)) {
				if (lines.size() < MAX_DISASSEMBLED_PREVIEW) {
					lines.add(new InstructionLine(str(ins.getAddress()), hexBytes(ins),
						ins.toString(), listing.getComment(CommentType.EOL, ins.getAddress())));
				}
				total++;
			}
			return new Disassembled(str(addr), mode.lower(), setup.applied(), setup.note(), total,
				lines, total > lines.size());
		});
	}

	/**
	 * Sets a register (typically a context register such as ARM's TMode) to a value over the
	 * inclusive range [start, end]. The value is a decimal or 0x-prefixed integer that must fit
	 * the register. Existing instructions are not re-decoded.
	 */
	public RegisterSet setRegisterValue(Program program, String registerName, String start,
			String end, String valueText) {
		if (registerName == null || registerName.isBlank()) {
			throw McpException.missingParameter("register");
		}
		Address from = parseAddress(program, start);
		Address to = parseAddress(program, end);
		if (!from.getAddressSpace().equals(to.getAddressSpace())) {
			throw McpException.invalidParameter("start and end must be in the same address space");
		}
		if (to.compareTo(from) < 0) {
			throw McpException.invalidParameter(
				"start (" + from + ") is after end (" + to + "); end is inclusive");
		}
		ProgramContext ctx = program.getProgramContext();
		Register register = ctx.getRegister(registerName.trim());
		if (register == null) {
			throw McpException.notFound("Register '" + registerName + "' does not exist in " +
				program.getLanguageID());
		}
		if (!program.getMemory().contains(from) || !program.getMemory().contains(to)) {
			throw McpException.notFound("start and end must both be in memory (" + from + ".." +
				to + ")");
		}
		BigInteger value = parseInteger(valueText, "value");
		int bits = register.getBitLength();
		BigInteger max = BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);
		BigInteger min = BigInteger.ONE.shiftLeft(bits - 1).negate();
		if (value.compareTo(min) < 0 || value.compareTo(max) > 0) {
			throw McpException.invalidParameter("value " + valueText + " does not fit the " + bits +
				"-bit register " + register.getName());
		}
		BigInteger unsigned = value.signum() < 0 ? value.add(BigInteger.ONE.shiftLeft(bits)) : value;
		return transactions.write(program, "Set register value", () -> {
			BigInteger before = ctx.getValue(register, from, false);
			try {
				ctx.setValue(register, from, to, unsigned);
			}
			catch (ContextChangeException e) {
				throw McpException.invalidParameter(
					"Cannot set " + register.getName() + ": " + e.getMessage());
			}
			BigInteger after = ctx.getValue(register, from, false);
			return new RegisterSet(register.getName(), str(from), str(to), hexOrNull(after),
				hexOrNull(before));
		});
	}

	private static String hexOrNull(BigInteger value) {
		return value == null ? null : "0x" + value.toString(16);
	}

	private static BigInteger parseInteger(String text, String name) {
		if (text == null || text.isBlank()) {
			throw McpException.missingParameter(name);
		}
		String t = text.trim();
		boolean negative = t.startsWith("-");
		if (negative) {
			t = t.substring(1);
		}
		try {
			BigInteger v = t.startsWith("0x") || t.startsWith("0X")
					? new BigInteger(t.substring(2), 16)
					: new BigInteger(t);
			return negative ? v.negate() : v;
		}
		catch (NumberFormatException e) {
			throw McpException.invalidParameter(
				name + " must be a decimal or 0x-prefixed hex integer (got '" + text + "')");
		}
	}

	// ------------------------------------------------------------------------------------------
	// Comments
	// ------------------------------------------------------------------------------------------

	public static CommentType parseCommentType(String type) {
		if (type == null || type.isBlank()) {
			throw McpException.missingParameter("type");
		}
		try {
			return CommentType.valueOf(type.trim().toUpperCase(Locale.ROOT));
		}
		catch (IllegalArgumentException e) {
			throw McpException.invalidParameter("Unknown comment type '" + type +
				"'; use pre, post, eol, plate, or repeatable");
		}
	}

	public Comments getComments(Program program, String address) {
		Address addr = parseAddress(program, address);
		requireMemory(program, addr);
		Listing listing = program.getListing();
		return new Comments(str(addr), listing.getComment(CommentType.PRE, addr),
			listing.getComment(CommentType.POST, addr), listing.getComment(CommentType.EOL, addr),
			listing.getComment(CommentType.PLATE, addr),
			listing.getComment(CommentType.REPEATABLE, addr));
	}

	/** Sets (or, with empty text, clears) one comment of the given type. */
	public CommentSet setComment(Program program, String address, String type, String text) {
		CommentType commentType = parseCommentType(type);
		if (text == null) {
			throw McpException.missingParameter("text");
		}
		Address addr = parseAddress(program, address);
		requireMemory(program, addr);
		return transactions.write(program,
			"Set " + commentType.name().toLowerCase(Locale.ROOT) + " comment", () -> {
				program.getListing().setComment(addr, commentType, text.isEmpty() ? null : text);
				return new CommentSet(str(addr), commentType.name(),
					program.getListing().getComment(commentType, addr));
			});
	}

	private static void requireMemory(Program program, Address addr) {
		if (!program.getMemory().contains(addr)) {
			throw McpException.notFound("No memory at " + addr);
		}
	}

	// ------------------------------------------------------------------------------------------
	// Symbols and labels
	// ------------------------------------------------------------------------------------------

	/**
	 * Lists symbols (labels, functions, classes, namespaces, libraries; not parameters or local
	 * variables) in address order. {@code namespace} keeps only the direct members of that
	 * namespace ("Global" for the global one); {@code filter} is a case-insensitive substring of
	 * the qualified name.
	 */
	public Page<SymbolInfo> listSymbols(Program program, String namespace, String filter,
			int offset, int limit) {
		SymbolTable st = program.getSymbolTable();
		Namespace wanted = null;
		if (namespace != null && !namespace.isBlank()) {
			wanted = findNamespace(program, namespace);
			if (wanted == null) {
				throw McpException.notFound("Namespace not found: " + namespace);
			}
		}
		String needle = filter == null || filter.isEmpty() ? null : filter.toLowerCase(Locale.ROOT);
		Page.Builder<SymbolInfo> page = new Page.Builder<>(offset, limit);
		for (Symbol s : st.getSymbolIterator(true)) {
			SymbolType type = s.getSymbolType();
			if (type == SymbolType.PARAMETER || type == SymbolType.LOCAL_VAR || s.isDynamic()) {
				continue;
			}
			if (wanted != null && s.getParentNamespace().getID() != wanted.getID()) {
				continue;
			}
			if (needle != null && !s.getName(true).toLowerCase(Locale.ROOT).contains(needle)) {
				continue;
			}
			page.offer(() -> symbolInfo(s));
		}
		return page.build();
	}

	private static SymbolInfo symbolInfo(Symbol s) {
		Namespace parent = s.getParentNamespace();
		return new SymbolInfo(s.getName(), str(s.getAddress()),
			parent == null || parent.isGlobal() ? "Global" : parent.getName(true),
			s.getSymbolType().toString(), s.getSource().name(), s.isPrimary(), s.isExternal());
	}

	/** The namespace for a "A::B" path ("Global" or "" is the global one), or null. */
	private static Namespace findNamespace(Program program, String path) {
		Namespace ns = program.getGlobalNamespace();
		String trimmed = path.trim();
		if (trimmed.isEmpty() || trimmed.equalsIgnoreCase("Global")) {
			return ns;
		}
		SymbolTable st = program.getSymbolTable();
		for (String part : trimmed.split("::", -1)) {
			if (part.isBlank()) {
				throw McpException.invalidParameter("Invalid namespace path: '" + path + "'");
			}
			ns = st.getNamespace(part, ns);
			if (ns == null) {
				return null;
			}
		}
		return ns;
	}

	/**
	 * Creates a user-defined label. A missing {@code namespace} path is created (as plain
	 * namespaces). NAME_CONFLICT if the same label already exists at that address.
	 */
	public LabelCreated createLabel(Program program, String address, String name,
			String namespace) {
		if (name == null || name.isBlank()) {
			throw McpException.missingParameter("name");
		}
		if (SymbolUtilities.containsInvalidChars(name)) {
			throw McpException.invalidParameter("Invalid label name: '" + name + "'");
		}
		Address addr = parseAddress(program, address);
		requireMemory(program, addr);
		SymbolTable st = program.getSymbolTable();
		boolean hasNamespace = namespace != null && !namespace.isBlank() &&
			!namespace.trim().equalsIgnoreCase("Global");
		Namespace existing = hasNamespace ? findNamespace(program, namespace)
				: program.getGlobalNamespace();
		if (existing != null) {
			Symbol same = st.getSymbol(name, addr, existing);
			if (same != null) {
				throw McpException.conflict("A label named '" + name + "' already exists at " +
					addr + " in " + (existing.isGlobal() ? "Global" : existing.getName(true)));
			}
		}
		return transactions.write(program, "Create label", () -> {
			Namespace target = existing;
			boolean created = false;
			if (target == null) {
				target = program.getGlobalNamespace();
				for (String part : namespace.trim().split("::", -1)) {
					Namespace child = st.getNamespace(part, target);
					if (child == null) {
						child = st.getOrCreateNameSpace(target, part, SourceType.USER_DEFINED);
						created = true;
					}
					target = child;
				}
			}
			Symbol symbol = st.createLabel(addr, name, target, SourceType.USER_DEFINED);
			return new LabelCreated(symbolInfo(symbol), created);
		});
	}

	/**
	 * Deletes the label called {@code name} (simple or qualified) at an address. Function symbols
	 * are not deleted by this tool. AMBIGUOUS_NAME if several namespaces hold that name there.
	 */
	public LabelDeleted deleteLabel(Program program, String address, String name) {
		if (name == null || name.isBlank()) {
			throw McpException.missingParameter("name");
		}
		Address addr = parseAddress(program, address);
		List<Symbol> matches = new ArrayList<>();
		for (Symbol s : program.getSymbolTable().getSymbols(addr)) {
			if (s.getName().equals(name) || s.getName(true).equals(name)) {
				matches.add(s);
			}
		}
		if (matches.isEmpty()) {
			throw McpException.notFound("No symbol named '" + name + "' at " + addr);
		}
		if (matches.size() > 1) {
			List<String> where = new ArrayList<>();
			for (Symbol s : matches) {
				where.add(s.getName(true));
			}
			throw McpException.ambiguous("'" + name + "' matches " + matches.size() +
				" symbols at " + addr + "; use the qualified name: " + String.join(", ", where));
		}
		Symbol symbol = matches.get(0);
		if (symbol.getSymbolType() != SymbolType.LABEL) {
			throw McpException.invalidParameter("'" + symbol.getName(true) + "' at " + addr +
				" is a " + symbol.getSymbolType() +
				" symbol, not a label; only labels can be deleted");
		}
		SymbolInfo info = symbolInfo(symbol);
		return transactions.write(program, "Delete label", () -> {
			if (!symbol.delete()) {
				throw McpException.failed("Could not delete label '" + name + "' at " + addr);
			}
			return new LabelDeleted(str(addr), info.name(), info.namespace());
		});
	}

	// ------------------------------------------------------------------------------------------
	// Function attributes
	// ------------------------------------------------------------------------------------------

	/**
	 * Changes no-return, inline, calling convention and tags of the function at or containing an
	 * address. Only the given attributes are modified; at least one is required.
	 */
	public AttributesSet setFunctionAttributes(Program program, String address, Boolean noReturn,
			Boolean inline, String callingConvention, List<String> tagsAdd,
			List<String> tagsRemove) {
		boolean hasConvention = callingConvention != null && !callingConvention.isBlank();
		List<String> add = cleanTags(tagsAdd, "tags_add");
		List<String> remove = cleanTags(tagsRemove, "tags_remove");
		if (noReturn == null && inline == null && !hasConvention && add.isEmpty() &&
			remove.isEmpty()) {
			throw McpException.invalidParameter("Give at least one of no_return, inline, " +
				"calling_convention, tags_add, tags_remove");
		}
		for (String tag : add) {
			if (remove.contains(tag)) {
				throw McpException.invalidParameter(
					"Tag '" + tag + "' is in both tags_add and tags_remove");
			}
		}
		Function f = functionAt(program, address);
		String convention = hasConvention ? callingConvention.trim() : null;
		if (convention != null && !conventionNames(program).contains(convention)) {
			throw McpException.invalidParameter("Unknown calling convention '" + convention +
				"'; available: " + String.join(", ", conventionNames(program)));
		}
		return transactions.write(program, "Set function attributes", () -> {
			List<String> changes = new ArrayList<>();
			if (noReturn != null && noReturn != f.hasNoReturn()) {
				f.setNoReturn(noReturn);
				changes.add("no_return");
			}
			if (inline != null && inline != f.isInline()) {
				f.setInline(inline);
				changes.add("inline");
			}
			if (convention != null && !convention.equals(f.getCallingConventionName())) {
				f.setCallingConvention(convention);
				changes.add("calling_convention");
			}
			Set<String> present = new TreeSet<>(GhidraAnalysisService.tagNames(f));
			for (String tag : add) {
				if (!present.contains(tag)) {
					f.addTag(tag);
					changes.add("tag_added:" + tag);
				}
			}
			for (String tag : remove) {
				if (present.contains(tag)) {
					f.removeTag(tag);
					changes.add("tag_removed:" + tag);
				}
			}
			return new AttributesSet(ref(f), f.hasNoReturn(), f.isInline(),
				f.getCallingConventionName(), GhidraAnalysisService.tagNames(f), changes);
		});
	}

	private static List<String> cleanTags(List<String> tags, String name) {
		if (tags == null) {
			return List.of();
		}
		if (tags.size() > MAX_TAGS_PER_CALL) {
			throw McpException.invalidParameter(
				name + " has " + tags.size() + " tags; the maximum is " + MAX_TAGS_PER_CALL);
		}
		List<String> clean = new ArrayList<>();
		for (String tag : tags) {
			String t = tag == null ? "" : tag.trim();
			if (t.isEmpty() || t.length() > MAX_TAG_LENGTH || t.contains(",")) {
				throw McpException.invalidParameter(name + " contains an invalid tag '" + tag +
					"' (1 to " + MAX_TAG_LENGTH + " characters, no comma)");
			}
			if (!clean.contains(t)) {
				clean.add(t);
			}
		}
		return clean;
	}

	private static List<String> conventionNames(Program program) {
		List<String> names = new ArrayList<>();
		names.add(Function.DEFAULT_CALLING_CONVENTION_STRING);
		names.add(Function.UNKNOWN_CALLING_CONVENTION_STRING);
		for (PrototypeModel model : program.getCompilerSpec().getCallingConventions()) {
			names.add(model.getName());
		}
		return names;
	}

	// ------------------------------------------------------------------------------------------
	// References
	// ------------------------------------------------------------------------------------------

	private static String normalizeRefType(String text) {
		return text.trim().toUpperCase(Locale.ROOT).replace(' ', '_').replace('-', '_');
	}

	private static RefType parseRefType(String text) {
		if (text == null || text.isBlank()) {
			throw McpException.missingParameter("ref_type");
		}
		String wanted = normalizeRefType(text);
		List<String> names = new ArrayList<>();
		for (RefType type : RefTypeFactory.getMemoryRefTypes()) {
			if (normalizeRefType(type.getName()).equals(wanted)) {
				return type;
			}
			names.add(normalizeRefType(type.getName()));
		}
		throw McpException.invalidParameter(
			"Unknown reference type '" + text + "'; use one of: " + String.join(", ", names));
	}

	private static ReferenceInfo referenceInfo(Reference r) {
		return new ReferenceInfo(str(r.getFromAddress()), str(r.getToAddress()),
			r.getReferenceType().getName(), r.getOperandIndex(), r.getSource().name(),
			r.isPrimary());
	}

	/**
	 * Adds a user-defined memory reference from an instruction or data address to any address
	 * (the target need not be mapped: peripheral registers are typical). {@code operandIndex} is
	 * the operand number, or -1 for the mnemonic. Adding the same reference again is a no-op
	 * ({@code created} false); the same from/to/operand with another type is a CONFLICT.
	 */
	public ReferenceAdded addReference(Program program, String from, String to, String refType,
			int operandIndex) {
		Address source = parseAddress(program, from);
		Address target = parseAddress(program, to);
		RefType type = parseRefType(refType);
		CodeUnit cu = program.getMemory().contains(source)
				? program.getListing().getCodeUnitContaining(source)
				: null;
		if (cu == null) {
			throw McpException.notFound("No memory at " + source);
		}
		if (!cu.getMinAddress().equals(source)) {
			throw McpException.invalidParameter(source + " is inside the code unit that starts at " +
				cu.getMinAddress() + "; use its first address");
		}
		if (operandIndex < ReferenceManager.MNEMONIC ||
			(operandIndex != ReferenceManager.MNEMONIC && operandIndex >= cu.getNumOperands())) {
			throw McpException.invalidParameter("operand_index " + operandIndex +
				" is invalid at " + source + " (the code unit has " + cu.getNumOperands() +
				" operand(s); use -1 for the mnemonic)");
		}
		ReferenceManager rm = program.getReferenceManager();
		Reference existing = rm.getReference(source, target, operandIndex);
		if (existing != null) {
			if (existing.getReferenceType().equals(type)) {
				return new ReferenceAdded(referenceInfo(existing), false);
			}
			throw McpException.mismatch("A " + existing.getReferenceType().getName() +
				" reference already exists from " + source + " to " + target + " (operand " +
				operandIndex + "); remove it first to change its type");
		}
		return transactions.write(program, "Add reference", () -> {
			Reference r = rm.addMemoryReference(source, target, type, SourceType.USER_DEFINED,
				operandIndex);
			return new ReferenceAdded(referenceInfo(r), true);
		});
	}

	/** Removes the reference from/to/operand, whoever created it. NOT_FOUND if there is none. */
	public ReferenceInfo removeReference(Program program, String from, String to,
			int operandIndex) {
		Address source = parseAddress(program, from);
		Address target = parseAddress(program, to);
		ReferenceManager rm = program.getReferenceManager();
		Reference existing = rm.getReference(source, target, operandIndex);
		if (existing == null) {
			throw McpException.notFound("No reference from " + source + " to " + target +
				" at operand " + operandIndex);
		}
		ReferenceInfo info = referenceInfo(existing);
		return transactions.write(program, "Remove reference", () -> {
			rm.delete(existing);
			return info;
		});
	}

	// ------------------------------------------------------------------------------------------
	// Call graph
	// ------------------------------------------------------------------------------------------

	private record Edge(Address from, Address to) {
	}

	/**
	 * Breadth-first call graph around a function, following callees or callers up to {@code depth}
	 * levels and {@code maxNodes} functions. Edges always go from caller to callee. Back edges
	 * (cycles, including recursion) are flagged and never followed twice.
	 */
	public CallGraph getCallGraph(Program program, String address, String direction, int depth,
			int maxNodes) {
		String dir = direction == null || direction.isBlank() ? "callees"
				: direction.trim().toLowerCase(Locale.ROOT);
		if (!dir.equals("callees") && !dir.equals("callers")) {
			throw McpException.invalidParameter(
				"direction must be 'callees' or 'callers' (got '" + direction + "')");
		}
		if (depth < 1 || depth > MAX_CALL_GRAPH_DEPTH) {
			throw McpException.invalidParameter("depth must be between 1 and " +
				MAX_CALL_GRAPH_DEPTH + " (got " + depth + ")");
		}
		if (maxNodes < 1 || maxNodes > MAX_CALL_GRAPH_NODES) {
			throw McpException.invalidParameter("max_nodes must be between 1 and " +
				MAX_CALL_GRAPH_NODES + " (got " + maxNodes + ")");
		}
		boolean callees = dir.equals("callees");
		Function root = functionAt(program, address);

		Map<Address, Function> functions = new LinkedHashMap<>();
		Map<Address, Integer> depths = new HashMap<>();
		Set<Edge> edges = new LinkedHashSet<>();
		ArrayDeque<Function> queue = new ArrayDeque<>();
		functions.put(root.getEntryPoint(), root);
		depths.put(root.getEntryPoint(), 0);
		queue.add(root);
		boolean truncated = false;
		boolean depthLimited = false;
		while (!queue.isEmpty()) {
			Function f = queue.poll();
			int d = depths.get(f.getEntryPoint());
			List<Function> neighbors = new ArrayList<>(callees
					? f.getCalledFunctions(TaskMonitor.DUMMY)
					: f.getCallingFunctions(TaskMonitor.DUMMY));
			neighbors.sort(Comparator.comparing(Function::getEntryPoint));
			if (d >= depth) {
				depthLimited |= !neighbors.isEmpty();
				continue;
			}
			for (Function n : neighbors) {
				Address key = n.getEntryPoint();
				if (!functions.containsKey(key)) {
					if (functions.size() >= maxNodes) {
						truncated = true;
						continue;
					}
					functions.put(key, n);
					depths.put(key, d + 1);
					queue.add(n);
				}
				edges.add(callees ? new Edge(f.getEntryPoint(), key)
						: new Edge(key, f.getEntryPoint()));
			}
		}

		Set<Edge> back = backEdges(functions.keySet(), edges);
		List<CallGraphNode> nodes = new ArrayList<>();
		for (Function f : functions.values()) {
			nodes.add(new CallGraphNode(f.getName(true), str(f.getEntryPoint()),
				depths.get(f.getEntryPoint()), f.isExternal(), f.isThunk()));
		}
		List<CallGraphEdge> out = new ArrayList<>();
		for (Edge e : edges) {
			out.add(new CallGraphEdge(str(e.from()), str(e.to()), back.contains(e)));
		}
		return new CallGraph(ref(root), dir, depth, maxNodes, nodes, out, back.size(), truncated,
			depthLimited);
	}

	/** Edges that point to a node still on the DFS stack. */
	private static Set<Edge> backEdges(Set<Address> nodes, Set<Edge> edges) {
		Map<Address, List<Address>> next = new HashMap<>();
		for (Edge e : edges) {
			next.computeIfAbsent(e.from(), k -> new ArrayList<>()).add(e.to());
		}
		Set<Edge> back = new HashSet<>();
		Set<Address> done = new HashSet<>();
		Set<Address> onStack = new HashSet<>();
		for (Address start : nodes) {
			if (done.contains(start)) {
				continue;
			}
			// Iterative DFS: the cursor stack holds the index of the next child of each path node.
			ArrayDeque<Address> path = new ArrayDeque<>();
			ArrayDeque<Integer> cursor = new ArrayDeque<>();
			path.push(start);
			cursor.push(0);
			onStack.add(start);
			while (!path.isEmpty()) {
				Address node = path.peek();
				int i = cursor.pop();
				List<Address> children = next.getOrDefault(node, Collections.emptyList());
				if (i < children.size()) {
					cursor.push(i + 1);
					Address child = children.get(i);
					if (onStack.contains(child)) {
						back.add(new Edge(node, child));
					}
					else if (!done.contains(child)) {
						path.push(child);
						cursor.push(0);
						onStack.add(child);
					}
				}
				else {
					path.pop();
					onStack.remove(node);
					done.add(node);
				}
			}
		}
		return back;
	}

	// ------------------------------------------------------------------------------------------
	// Decompiler views
	// ------------------------------------------------------------------------------------------

	/**
	 * The variables of the decompiler's view of a function (the ones rename_variable and
	 * set_local_variable_type act on): parameters in order, then locals by name.
	 */
	public FunctionVariables getFunctionVariables(Program program, String address,
			TaskMonitor monitor) {
		Function f = functionAt(program, address);
		return GhidraAnalysisService.withDecompiler(program, f, monitor, results -> {
			HighFunction hf = GhidraAnalysisService.highFunction(results);
			List<HighSymbol> params = new ArrayList<>();
			List<HighSymbol> locals = new ArrayList<>();
			Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols();
			while (it.hasNext()) {
				HighSymbol s = it.next();
				(s.isParameter() ? params : locals).add(s);
			}
			params.sort(Comparator.comparingInt(HighSymbol::getCategoryIndex));
			locals.sort(Comparator.comparing(HighSymbol::getName));
			List<VariableInfo> variables = new ArrayList<>();
			boolean truncated = false;
			for (List<HighSymbol> group : List.of(params, locals)) {
				for (HighSymbol s : group) {
					if (variables.size() >= MAX_VARIABLES) {
						truncated = true;
						break;
					}
					variables.add(variableInfo(s));
				}
			}
			return new FunctionVariables(ref(f), variables, truncated);
		});
	}

	private static VariableInfo variableInfo(HighSymbol s) {
		VariableStorage storage = s.getStorage();
		Integer stackOffset = storage != null && storage.isStackStorage()
				? storage.getStackOffset()
				: null;
		String register = storage != null && storage.isRegisterStorage() &&
			storage.getRegister() != null ? storage.getRegister().getName() : null;
		return new VariableInfo(s.getName(),
			s.getDataType() != null ? s.getDataType().getDisplayName() : null, s.getSize(),
			s.isParameter() ? "parameter" : "local", s.isParameter() ? s.getCategoryIndex() : null,
			storage != null ? storage.toString() : null, stackOffset, register);
	}

	/**
	 * The jump tables (switch statements) the decompiler recovered in a function: the address of
	 * the indirect jump, its case targets (with the case value when known) and where the table is
	 * loaded from.
	 */
	public JumpTables listJumpTables(Program program, String address, TaskMonitor monitor) {
		Function f = functionAt(program, address);
		return GhidraAnalysisService.withDecompiler(program, f, monitor, results -> {
			HighFunction hf = GhidraAnalysisService.highFunction(results);
			JumpTable[] found = hf.getJumpTables();
			List<JumpTableInfo> tables = new ArrayList<>();
			if (found != null) {
				for (JumpTable table : found) {
					if (tables.size() >= MAX_JUMP_TABLES) {
						break;
					}
					tables.add(jumpTableInfo(table));
				}
			}
			tables.sort(Comparator.comparing(JumpTableInfo::switchAddress,
				Comparator.nullsFirst(Comparator.naturalOrder())));
			return new JumpTables(ref(f), tables);
		});
	}

	private static JumpTableInfo jumpTableInfo(JumpTable table) {
		Address[] cases = table.getCases();
		Integer[] values = table.getLabelValues();
		int n = cases == null ? 0 : cases.length;
		List<JumpCase> list = new ArrayList<>();
		for (int i = 0; i < n && i < MAX_JUMP_TABLE_CASES; i++) {
			Integer value = values != null && i < values.length ? values[i] : null;
			list.add(new JumpCase(str(cases[i]), value));
		}
		List<LoadTableInfo> loads = new ArrayList<>();
		if (table.getLoadTables() != null) {
			for (JumpTable.LoadTable load : table.getLoadTables()) {
				loads.add(new LoadTableInfo(str(load.getAddress()), load.getSize(), load.getNum()));
			}
		}
		return new JumpTableInfo(str(table.getSwitchAddress()), n, list, loads,
			n > MAX_JUMP_TABLE_CASES);
	}
}
