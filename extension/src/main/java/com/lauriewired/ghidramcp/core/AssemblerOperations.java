package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.hex;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.str;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

import com.lauriewired.ghidramcp.core.GhidraAnalysisService.WriteExecutor;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.AssemblyException;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/** Assembles one instruction with Ghidra's SLEIGH-based assembler, optionally patching it in. */
public class AssemblerOperations {

	public static final int MAX_INSTRUCTION_TEXT_LENGTH = 256;

	/**
	 * Result of assemble_at. {@code bytes} are the bytes produced (hex, spaced). {@code oldBytes} are
	 * the bytes now at the address, over the same length. With {@code written} false (dry run) the
	 * program is unchanged. {@code oldInstructionLength} is the length of the instruction decoded at
	 * the address before, if any: when it is longer than {@code length}, its tail still holds the old
	 * encoding. {@code redisassembled} says the new instruction was decoded. {@code assembledAs} is
	 * the text the assembler accepted: the assembler is case-sensitive (x86 wants "MOV EAX,0x1",
	 * ARM "mov r0,#1"), so when the text as given fails it is tried in upper then lower case.
	 */
	public record Assembled(String address, String instruction, String assembledAs, String bytes,
			int length,
			boolean dryRun, boolean written, String oldBytes, String oldInstruction,
			Integer oldInstructionLength, int instructionsCleared, boolean redisassembled,
			String mode, boolean modeApplied, String note) {
	}

	private final Transactions transactions;

	public AssemblerOperations(WriteExecutor writeExecutor) {
		this.transactions = new Transactions(writeExecutor);
	}

	public Assembled assembleAt(Program program, String address, String instructionText,
			boolean dryRun, String expected, String modeText, TaskMonitor monitor) {
		if (instructionText == null || instructionText.isBlank()) {
			throw McpException.missingParameter("instruction");
		}
		String text = instructionText.trim();
		if (text.length() > MAX_INSTRUCTION_TEXT_LENGTH || text.indexOf('\n') >= 0 ||
			text.indexOf('\r') >= 0) {
			throw McpException.invalidParameter("instruction must be one line of at most " +
				MAX_INSTRUCTION_TEXT_LENGTH + " characters");
		}
		CodeOperations.Mode mode = CodeOperations.Mode.parse(modeText);
		Address given = parseAddress(program, address);
		CodeOperations.ModeSetup setup = CodeOperations.prepareMode(program, mode, given);
		Address addr = setup.address();
		Memory memory = program.getMemory();
		MemoryBlock block = memory.getBlock(addr);
		if (block == null) {
			throw McpException.notFound("No memory at " + addr);
		}
		byte[] expectedBytes = null;
		if (expected != null && !expected.isBlank()) {
			expectedBytes = GhidraAnalysisService.HexBytes.parse(expected, "expected", false).values();
		}

		Encoded encoded = assemble(program, addr, text, setup);
		byte[] assembled = encoded.bytes();
		if (expectedBytes != null && expectedBytes.length != assembled.length) {
			throw McpException.invalidParameter("expected is " + expectedBytes.length +
				" bytes long but the instruction assembles to " + assembled.length + " bytes (" +
				hex(assembled) + "); they must be the same length");
		}
		Listing listing = program.getListing();
		Instruction existing = listing.getInstructionAt(addr);
		String oldInstruction = existing != null ? existing.toString() : null;
		Integer oldLength = existing != null ? existing.getLength() : null;

		if (dryRun) {
			byte[] now = new byte[assembled.length];
			String nowHex = null;
			try {
				if (memory.getBytes(addr, now) == now.length) {
					nowHex = hex(now);
				}
			}
			catch (MemoryAccessException e) {
				nowHex = null;
			}
			return new Assembled(str(addr), text, encoded.text(), hex(assembled), assembled.length,
				true, false, nowHex, oldInstruction, oldLength, 0, false, mode.name().toLowerCase(Locale.ROOT),
				setup.applied(), setup.note());
		}

		byte[] expectedFinal = expectedBytes;
		return transactions.write(program, "Assemble", () -> {
			if (block.isOverlay() || block.isExternalBlock()) {
				throw McpException.invalidParameter("Block '" + block.getName() + "' at " + addr +
					" is an overlay or external block; writing to it is not allowed");
			}
			if (!block.isInitialized()) {
				throw McpException.invalidParameter("Block '" + block.getName() + "' at " + addr +
					" is not initialized (it holds no bytes)");
			}
			Address last;
			try {
				last = addr.addNoWrap(assembled.length - 1L);
			}
			catch (AddressOverflowException e) {
				throw McpException.invalidParameter("The " + assembled.length +
					" assembled bytes run past the end of the address space");
			}
			if (!block.contains(last)) {
				throw McpException.invalidParameter("The " + assembled.length + " assembled bytes at " +
					addr + " run past the end of block '" + block.getName() + "' (ends at " +
					block.getEnd() + ")");
			}
			byte[] old = new byte[assembled.length];
			memory.getBytes(addr, old);
			if (expectedFinal != null && !Arrays.equals(old, expectedFinal)) {
				throw McpException.mismatch("Current bytes at " + addr + " are [" + hex(old) +
					"], not the expected [" + hex(expectedFinal) + "]; nothing was written");
			}

			// Same clearing rules as write_bytes: whole instructions overlapping the patch go.
			AddressSet stale = new AddressSet();
			AddressSet otherStarts = new AddressSet();
			int cleared = 0;
			Instruction first = listing.getInstructionContaining(addr);
			if (first != null) {
				stale.add(first.getMinAddress(), first.getMaxAddress());
				cleared++;
				if (!first.getMinAddress().equals(addr)) {
					otherStarts.add(first.getMinAddress());
				}
			}
			InstructionIterator it = listing.getInstructions(new AddressSet(addr, last), true);
			while (it.hasNext()) {
				Instruction ins = it.next();
				if (first != null && ins.getMinAddress().equals(first.getMinAddress())) {
					continue;
				}
				stale.add(ins.getMinAddress(), ins.getMaxAddress());
				cleared++;
			}
			for (AddressRange range : stale) {
				listing.clearCodeUnits(range.getMinAddress(), range.getMaxAddress(), false);
			}
			memory.setBytes(addr, assembled);

			// ARM/Thumb: make the context of the new bytes the one they were assembled with.
			if (setup.context() != null) {
				Register tmode = setup.context().getRegister();
				BigInteger want = setup.context().getUnsignedValue();
				BigInteger have = program.getProgramContext().getValue(tmode, addr, false);
				if (have == null || have.compareTo(want) != 0) {
					program.getProgramContext().setValue(tmode, addr, last, want);
				}
			}
			AddressSet newRange = new AddressSet(addr, last);
			DisassembleCommand cmd = new DisassembleCommand(addr, newRange, true);
			cmd.enableCodeAnalysis(false);
			boolean decoded = cmd.applyTo(program, monitor) && listing.getInstructionAt(addr) != null;
			if (!otherStarts.isEmpty()) {
				DisassembleCommand rest = new DisassembleCommand(otherStarts, stale, true);
				rest.enableCodeAnalysis(false);
				rest.applyTo(program, monitor);
			}
			return new Assembled(str(addr), text, encoded.text(), hex(assembled), assembled.length,
				false, true, hex(old), oldInstruction, oldLength, cleared, decoded,
				mode.name().toLowerCase(Locale.ROOT), setup.applied(), setup.note());
		});
	}

	private record Encoded(byte[] bytes, String text) {
	}

	/** The bytes of one instruction at {@code addr}, in the program's context (or the given mode). */

	/** Upper case, except that a hexadecimal literal keeps its lower case "0x" prefix ("0x2A"). */
	private static String upperKeepingHexPrefix(String text) {
		return java.util.regex.Pattern.compile("(?i)\\b0x([0-9a-f]+)\\b").matcher(text.toUpperCase(Locale.ROOT))
			.replaceAll(m -> "0x" + m.group(1));
	}

	private static Encoded assemble(Program program, Address addr, String text,
			CodeOperations.ModeSetup setup) {
		Assembler assembler;
		try {
			assembler = Assemblers.getAssembler(program);
		}
		catch (RuntimeException e) {
			throw McpException.unsupported("No assembler is available for " +
				program.getLanguageID() + ": " + e.getMessage());
		}
		AssemblyPatternBlock ctx;
		try {
			RegisterValue context = program.getProgramContext().getDisassemblyContext(addr);
			if (setup.context() != null && context != null) {
				context = context.assign(setup.context().getRegister(),
					setup.context().getUnsignedValue());
			}
			ctx = (context == null ? assembler.getContextAt(addr)
					: AssemblyPatternBlock.fromRegisterValue(context)).fillMask();
		}
		catch (RuntimeException e) {
			throw new McpException("ASSEMBLY_FAILED", 422,
				"Cannot work out the assembly context at " + addr + ": " + firstLine(e.getMessage()),
				e);
		}
		Set<String> candidates = new LinkedHashSet<>();
		candidates.add(text);
		candidates.add(upperKeepingHexPrefix(text));
		candidates.add(text.toUpperCase(Locale.ROOT));
		candidates.add(text.toLowerCase(Locale.ROOT));
		String firstFailure = null;
		for (String candidate : candidates) {
			try {
				byte[] bytes = assembler.assembleLine(addr, candidate, ctx);
				if (bytes != null && bytes.length > 0) {
					return new Encoded(bytes, candidate);
				}
			}
			catch (AssemblyException | RuntimeException e) {
				if (firstFailure == null) {
					firstFailure = firstLine(e.getMessage());
				}
			}
		}
		throw new McpException("ASSEMBLY_FAILED", 422, "Cannot assemble '" + text + "' at " + addr +
			": " + (firstFailure != null ? firstFailure : "no encoding found") +
			" (tried as written, in upper case and in lower case: the assembler is " +
			"case-sensitive, and on ARM the TMode context decides between ARM and Thumb)");
	}

	private static String firstLine(String message) {
		if (message == null || message.isBlank()) {
			return "no encoding found";
		}
		String line = message.strip().split("\\R", 2)[0];
		return line.length() > 300 ? line.substring(0, 300) + "..." : line;
	}
}
