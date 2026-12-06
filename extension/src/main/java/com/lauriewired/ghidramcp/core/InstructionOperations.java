package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.functionAt;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.hexBytes;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.refOrNull;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.ref;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.str;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import com.lauriewired.ghidramcp.core.Model.FunctionRef;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeBlock;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.task.TaskMonitor;

/**
 * Read-only views of code: a filtered search over the decoded instructions and the p-code
 * (Ghidra's intermediate language) of an instruction or of a decompiled function.
 */
public class InstructionOperations {

	/** Matches a search_instructions call walks through before it stops. */
	public static final int MAX_INSTRUCTION_MATCHES = 10_000;
	/** Instructions a search_instructions call examines before it stops. */
	public static final long MAX_SCANNED_INSTRUCTIONS = 5_000_000L;
	/** Wall-clock budget of one search_instructions call. */
	public static final long SEARCH_BUDGET_MILLIS = 20_000;
	public static final int MAX_REGEX_LENGTH = 256;
	public static final int MAX_MNEMONIC_LENGTH = 32;
	/** Operations listed for one instruction (raw level). */
	public static final int MAX_RAW_PCODE_OPS = 1000;
	/** Operations listed for one function (high level), all blocks together. */
	public static final int MAX_HIGH_PCODE_OPS = 5000;
	public static final int MAX_PCODE_BLOCKS = 1000;

	public record InstructionMatch(String address, String mnemonic, String instruction,
			String bytes, FunctionRef function) {
	}

	/**
	 * A page of matches. {@code scanned} is the number of instructions examined; {@code truncated}
	 * is true when the search stopped early ({@code stoppedBy}: "match_limit", "scan_limit" or
	 * "time_limit"), so {@code total} is only a lower bound.
	 */
	public record InstructionMatches(List<InstructionMatch> items, int offset, int limit, int total,
			boolean hasMore, boolean truncated, String stoppedBy, long scanned) {
	}

	/**
	 * One p-code operation. Varnodes read "RAX:8" (register, size in bytes), "const:0x1:4",
	 * "unique:0x1000:8" or "ram:0x401000:4"; the space operand of LOAD and STORE reads
	 * "space:ram".
	 */
	public record PcodeOpInfo(String address, String op, String output, List<String> inputs) {
	}

	public record PcodeRaw(String address, String level, String instruction, int length,
			List<PcodeOpInfo> ops, boolean truncated) {
	}

	public record PcodeBlockInfo(int index, String start, String stop, List<Integer> in,
			List<Integer> out, List<PcodeOpInfo> ops) {
	}

	public record PcodeHigh(FunctionRef function, String level, int opCount,
			List<PcodeBlockInfo> blocks, boolean truncated) {
	}

	// ------------------------------------------------------------------------------------------
	// search_instructions
	// ------------------------------------------------------------------------------------------

	/** Signals that the regex ran past the time budget. */
	private static final class SearchTimeout extends RuntimeException {
		private static final long serialVersionUID = 1L;

		SearchTimeout() {
			super("search time budget exceeded", null, false, false);
		}
	}

	/** A CharSequence that gives up when the deadline passes, so a hostile regex cannot hang. */
	private static final class DeadlineChars implements CharSequence {
		private final CharSequence text;
		private final long deadlineNanos;
		private int reads;

		DeadlineChars(CharSequence text, long deadlineNanos) {
			this.text = text;
			this.deadlineNanos = deadlineNanos;
		}

		@Override
		public int length() {
			return text.length();
		}

		@Override
		public char charAt(int index) {
			if ((++reads & 0x3ff) == 0 && System.nanoTime() - deadlineNanos > 0) {
				throw new SearchTimeout();
			}
			return text.charAt(index);
		}

		@Override
		public CharSequence subSequence(int start, int end) {
			return new DeadlineChars(text.subSequence(start, end), deadlineNanos);
		}

		@Override
		public String toString() {
			return text.toString();
		}
	}

	/**
	 * Finds decoded instructions. {@code mnemonic} is matched case-insensitively against the whole
	 * mnemonic, with * and ? as wildcards ("j*", "MOV"); {@code operandRegex} is a Java regular
	 * expression (case-insensitive, found anywhere) applied to the operands joined by commas, as
	 * Ghidra prints them ("RAX,qword ptr [RBP + -0x8]"); {@code scalar} keeps instructions with an
	 * operand scalar of that value (signed or unsigned reading). All given filters must match.
	 * Searches {@code start}..{@code end} (inclusive, both optional) or everything. Only
	 * instructions already in the listing are searched: undefined bytes are not.
	 */
	public InstructionMatches searchInstructions(Program program, String mnemonic,
			String operandRegex, String scalar, String start, String end, int offset, int limit) {
		Pattern mnemonicPattern = null;
		if (mnemonic != null && !mnemonic.isBlank()) {
			if (mnemonic.trim().length() > MAX_MNEMONIC_LENGTH) {
				throw McpException.invalidParameter(
					"mnemonic is longer than " + MAX_MNEMONIC_LENGTH + " characters");
			}
			mnemonicPattern = globToPattern(mnemonic.trim());
		}
		Pattern operandPattern = null;
		if (operandRegex != null && !operandRegex.isEmpty()) {
			if (operandRegex.length() > MAX_REGEX_LENGTH) {
				throw McpException.invalidParameter("operand_regex is " + operandRegex.length() +
					" characters long; the maximum is " + MAX_REGEX_LENGTH);
			}
			try {
				operandPattern = Pattern.compile(operandRegex, Pattern.CASE_INSENSITIVE);
			}
			catch (PatternSyntaxException e) {
				throw McpException.invalidParameter(
					"operand_regex is not a valid regular expression: " + e.getDescription());
			}
		}
		boolean hasScalar = scalar != null && !scalar.isBlank();
		long scalarBits = hasScalar ? ToolArgs.parseBits64(scalar, "scalar") : 0;
		if (mnemonicPattern == null && operandPattern == null && !hasScalar) {
			throw McpException.invalidParameter(
				"Give at least one of mnemonic, operand_regex and scalar");
		}
		boolean hasRange = start != null && !start.isBlank() || end != null && !end.isBlank();
		Listing listing = program.getListing();
		InstructionIterator it = hasRange
				? listing.getInstructions(ToolArgs.scope(program, start, end), true)
				: listing.getInstructions(true);

		FunctionManager fm = program.getFunctionManager();
		Page.Builder<InstructionMatch> page = new Page.Builder<>(offset, limit);
		long deadline = System.nanoTime() + SEARCH_BUDGET_MILLIS * 1_000_000L;
		long scanned = 0;
		int found = 0;
		String stoppedBy = null;
		try {
			while (it.hasNext()) {
				if (scanned >= MAX_SCANNED_INSTRUCTIONS) {
					stoppedBy = "scan_limit";
					break;
				}
				if ((scanned & 0x3ff) == 0 && System.nanoTime() - deadline > 0) {
					stoppedBy = "time_limit";
					break;
				}
				Instruction ins = it.next();
				scanned++;
				if (mnemonicPattern != null &&
					!mnemonicPattern.matcher(ins.getMnemonicString()).matches()) {
					continue;
				}
				if (hasScalar && !hasScalar(ins, scalarBits)) {
					continue;
				}
				if (operandPattern != null &&
					!operandPattern.matcher(new DeadlineChars(operandText(ins), deadline)).find()) {
					continue;
				}
				if (found >= MAX_INSTRUCTION_MATCHES) {
					stoppedBy = "match_limit";
					break;
				}
				found++;
				page.offer(() -> new InstructionMatch(str(ins.getAddress()),
					ins.getMnemonicString(), ins.toString(), hexBytes(ins),
					refOrNull(fm.getFunctionContaining(ins.getAddress()))));
			}
		}
		catch (SearchTimeout e) {
			stoppedBy = "time_limit";
		}
		Page<InstructionMatch> built = page.build();
		return new InstructionMatches(built.items(), built.offset(), built.limit(), built.total(),
			built.hasMore(), stoppedBy != null, stoppedBy, scanned);
	}

	private static Pattern globToPattern(String glob) {
		StringBuilder regex = new StringBuilder();
		for (char c : glob.toCharArray()) {
			switch (c) {
				case '*' -> regex.append(".*");
				case '?' -> regex.append('.');
				default -> regex.append(Pattern.quote(String.valueOf(c)));
			}
		}
		return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE);
	}

	private static String operandText(Instruction ins) {
		int n = ins.getNumOperands();
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < n; i++) {
			if (i > 0) {
				sb.append(',');
			}
			sb.append(ins.getDefaultOperandRepresentation(i));
		}
		return sb.toString();
	}

	private static boolean hasScalar(Instruction ins, long bits) {
		int n = ins.getNumOperands();
		for (int i = 0; i < n; i++) {
			for (Object o : ins.getOpObjects(i)) {
				if (o instanceof Scalar s &&
					(s.getSignedValue() == bits || s.getUnsignedValue() == bits)) {
					return true;
				}
			}
		}
		return false;
	}

	// ------------------------------------------------------------------------------------------
	// get_pcode
	// ------------------------------------------------------------------------------------------

	/**
	 * P-code of one instruction (level "raw": exactly what the instruction's semantics say, before
	 * any analysis) or of a whole function after decompilation (level "high": the decompiler's
	 * operations grouped in basic blocks, with SSA merges and no dead code).
	 */
	public Object getPcode(Program program, String address, String level, TaskMonitor monitor) {
		String wanted = level == null || level.isBlank() ? "raw"
				: level.trim().toLowerCase(Locale.ROOT);
		if (!wanted.equals("raw") && !wanted.equals("high")) {
			throw McpException.invalidParameter("level must be 'raw' or 'high' (got '" + level + "')");
		}
		return wanted.equals("raw") ? rawPcode(program, address)
				: highPcode(program, address, monitor);
	}

	private PcodeRaw rawPcode(Program program, String address) {
		Address addr = parseAddress(program, address);
		Listing listing = program.getListing();
		Instruction ins = listing.getInstructionAt(addr);
		if (ins == null) {
			Instruction around = listing.getInstructionContaining(addr);
			if (around != null) {
				throw McpException.invalidParameter(addr + " is inside the instruction at " +
					around.getMinAddress() + "; use the instruction's first address");
			}
			throw McpException.notFound("No instruction at " + addr +
				"; disassemble it first (disassemble_at)");
		}
		PcodeOp[] ops = ins.getPcode();
		List<PcodeOpInfo> list = new ArrayList<>();
		for (int i = 0; i < ops.length && i < MAX_RAW_PCODE_OPS; i++) {
			list.add(opInfo(program, ops[i]));
		}
		return new PcodeRaw(str(addr), "raw", ins.toString(), ins.getLength(), list,
			ops.length > MAX_RAW_PCODE_OPS);
	}

	private PcodeHigh highPcode(Program program, String address, TaskMonitor monitor) {
		Function f = functionAt(program, address);
		return GhidraAnalysisService.withDecompiler(program, f, monitor, results -> {
			HighFunction hf = GhidraAnalysisService.highFunction(results);
			List<PcodeBlockInfo> blocks = new ArrayList<>();
			int total = 0;
			boolean truncated = false;
			for (PcodeBlockBasic block : hf.getBasicBlocks()) {
				if (blocks.size() >= MAX_PCODE_BLOCKS) {
					truncated = true;
					break;
				}
				List<PcodeOpInfo> ops = new ArrayList<>();
				Iterator<PcodeOp> it = block.getIterator();
				while (it.hasNext()) {
					PcodeOp op = it.next();
					if (total >= MAX_HIGH_PCODE_OPS) {
						truncated = true;
						break;
					}
					ops.add(opInfo(program, op));
					total++;
				}
				blocks.add(new PcodeBlockInfo(block.getIndex(), str(block.getStart()),
					str(block.getStop()), edges(block, true), edges(block, false), ops));
				if (truncated) {
					break;
				}
			}
			return new PcodeHigh(ref(f), "high", total, blocks, truncated);
		});
	}

	private static List<Integer> edges(PcodeBlock block, boolean in) {
		List<Integer> list = new ArrayList<>();
		int n = in ? block.getInSize() : block.getOutSize();
		for (int i = 0; i < n; i++) {
			list.add((in ? block.getIn(i) : block.getOut(i)).getIndex());
		}
		return list;
	}

	private static PcodeOpInfo opInfo(Program program, PcodeOp op) {
		Language language = program.getLanguage();
		List<String> inputs = new ArrayList<>();
		for (int i = 0; i < op.getNumInputs(); i++) {
			Varnode in = op.getInput(i);
			boolean spaceOperand = i == 0 &&
				(op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE);
			inputs.add(in == null ? null : spaceOperand ? spaceText(program, in)
					: varnodeText(language, in));
		}
		Varnode out = op.getOutput();
		return new PcodeOpInfo(str(op.getSeqnum().getTarget()), op.getMnemonic(),
			out == null ? null : varnodeText(language, out), inputs);
	}

	private static String spaceText(Program program, Varnode space) {
		AddressSpace s = program.getAddressFactory().getAddressSpace((int) space.getOffset());
		return s == null ? varnodeText(program.getLanguage(), space) : "space:" + s.getName();
	}

	static String varnodeText(Language language, Varnode vn) {
		if (vn.isConstant()) {
			return "const:0x" + Long.toHexString(vn.getOffset()) + ":" + vn.getSize();
		}
		if (vn.isRegister()) {
			Register reg = language.getRegister(vn.getAddress(), vn.getSize());
			if (reg != null) {
				return reg.getName() + ":" + vn.getSize();
			}
		}
		return vn.getAddress().getAddressSpace().getName() + ":0x" +
			Long.toHexString(vn.getOffset()) + ":" + vn.getSize();
	}
}
