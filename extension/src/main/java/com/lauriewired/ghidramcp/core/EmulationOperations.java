package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

import com.lauriewired.ghidramcp.core.CodeOperations.Mode;
import com.lauriewired.ghidramcp.core.CodeOperations.ModeSetup;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.pcode.emu.PcodeEmulationCallbacks;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.AccessPcodeExecutionException;
import ghidra.pcode.exec.DecodePcodeExecutionException;
import ghidra.pcode.exec.InterruptPcodeExecutionException;
import ghidra.pcode.exec.PcodeArithmetic.Purpose;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeExecutorStatePiece;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.exec.SleighLinkException;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

/**
 * Emulation of a function (or of any code range) with Ghidra's p-code emulator, for the
 * {@code emulate_function} tool. It starts from the bytes of the program, applies the registers and
 * memory buffers asked for, runs until the function returns or a stop condition is met, and reports
 * registers and memory. The program is never modified: the emulator works on its own copy of the
 * memory (pages are copied lazily from the program) and nothing is executed natively.
 *
 * <p>
 * Built on {@code PcodeEmulator} and {@code PcodeEmulationCallbacks} only (not on the deprecated
 * {@code EmulatorHelper}). The emulation runs on a dedicated thread with a hard timeout; the HTTP
 * handler waits for it, so other requests are queued meanwhile (the backend is single-threaded).
 */
public class EmulationOperations {

	public static final int DEFAULT_MAX_STEPS = 100_000;
	public static final int MAX_STEPS = 5_000_000;
	/** Total bytes of the memory buffers given as input. */
	public static final int MAX_MEMORY_INPUT = 1 << 20;
	public static final int MAX_MEMORY_BUFFERS = 64;
	public static final int DEFAULT_STACK_SIZE = 0x10000;
	public static final int MIN_STACK_SIZE = 0x100;
	public static final int MAX_STACK_SIZE = 1 << 20;
	/** Instruction addresses kept in a trace. */
	public static final int MAX_TRACE = 10_000;
	public static final int MAX_READ_RANGES = 16;
	/** Bytes of one {@code read_memory} range, and of all of them together. */
	public static final int MAX_READ = 0x10000;
	public static final int MAX_READ_TOTAL = 0x20000;
	public static final int MAX_REGISTERS = 64;
	public static final int MAX_READ_REGISTERS = 128;
	public static final int MAX_STOP_ADDRESSES = 16;
	public static final int DEFAULT_TIMEOUT_SECONDS = 30;
	public static final int MAX_TIMEOUT_SECONDS = 60;
	/** Calls listed in {@code skipped_calls} (the count is exact). */
	public static final int MAX_SKIPPED_LISTED = 100;

	private static final long STACK_MARGIN = 0x100;
	private static final long SENTINEL_SIZE = 0x1000;
	/** Userops that raise a system call or an interrupt: reported as "interrupt". */
	private static final Pattern INTERRUPT_USEROP = Pattern
			.compile("userop '(syscall|sysenter|swi|svc|software_interrupt|interrupt|int|int3|trap)'",
				Pattern.CASE_INSENSITIVE);
	private static final String[] LINK_REGISTERS = { "lr", "LR", "ra", "RA", "x30", "X30" };

	/** A memory buffer to place in the emulated memory: an address and hex bytes. */
	public record MemoryInput(String address, String bytes) {
	}

	/** A range of emulated memory to report. */
	public record MemoryRange(String address, Integer length) {
	}

	/** Raw tool parameters; everything but {@code address} may be null. */
	public record Params(String address, String end, String mode, Map<String, String> registers,
			List<MemoryInput> memory, Integer stackSize, Integer maxSteps, List<String> stopAt,
			List<String> readRegisters, List<MemoryRange> readMemory, boolean trace,
			boolean skipCalls, String callReturnValue, Integer timeoutSeconds) {
	}

	/** A memory buffer after validation. */
	private record Buffer(Address address, byte[] data) {
	}

	/** A range to report after validation. */
	private record Range(Address address, int length) {
	}

	/** Everything the emulation thread needs, validated on the request thread. */
	private static final class Plan {
		Program program;
		SleighLanguage language;
		Address given;
		Address entry;
		ModeSetup mode;
		Map<Register, BigInteger> registers = new LinkedHashMap<>();
		List<Buffer> buffers = new ArrayList<>();
		int stackSize;
		int maxSteps;
		Set<Long> stops = new LinkedHashSet<>();
		List<Register> readRegisters;
		List<Range> readMemory = new ArrayList<>();
		boolean trace;
		boolean skipCalls;
		BigInteger callReturnValue = BigInteger.ZERO;
		long timeoutNanos;
		int timeoutSeconds;
		Address stackStart;
		Address stackEnd;
		Address sentinel;
		/** Memory the emulated code may read and write: program blocks, buffers and the stack. */
		AddressSet allowed = new AddressSet();
		/** Memory the emulated code may run: executable blocks and the buffers. */
		AddressSet executable = new AddressSet();
		/** Volatile blocks (peripherals): accessing them stops the emulation. */
		AddressSet mmio = new AddressSet();
		/** Program memory that has bytes to copy into the emulator. */
		AddressSet initialized = new AddressSet();
		List<String> notes = new ArrayList<>();
	}

	/** Why and where the emulation stopped, thrown from emulator callbacks. */
	private static final class EmuStop extends RuntimeException {
		private static final long serialVersionUID = 1L;
		final String reason;
		final Address address;

		EmuStop(String reason, Address address, String message) {
			super(message, null, false, false);
			this.reason = reason;
			this.address = address;
		}
	}

	// ------------------------------------------------------------------------------------------
	// Entry point (request thread)
	// ------------------------------------------------------------------------------------------

	public Map<String, Object> emulateFunction(Program program, Params params) {
		Plan plan = plan(program, params);
		ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
			Thread t = new Thread(r, "GhidraMCP-emulation");
			t.setDaemon(true);
			return t;
		});
		try {
			Future<Map<String, Object>> future = executor.submit(() -> new Run(plan).execute());
			try {
				return future.get(plan.timeoutSeconds + 10L, TimeUnit.SECONDS);
			}
			catch (TimeoutException e) {
				future.cancel(true);
				throw new McpException("TIMEOUT", 504, "The emulation did not stop within " +
					(plan.timeoutSeconds + 10) + " seconds and was cancelled");
			}
			catch (InterruptedException e) {
				future.cancel(true);
				Thread.currentThread().interrupt();
				throw McpException.failed("The emulation was interrupted");
			}
			catch (ExecutionException e) {
				Throwable cause = e.getCause();
				if (cause instanceof McpException m) {
					throw m;
				}
				throw McpException.failed("Emulation failed: " +
					(cause != null && cause.getMessage() != null ? cause.getMessage()
							: String.valueOf(cause)), cause);
			}
		}
		finally {
			executor.shutdownNow();
		}
	}

	// ------------------------------------------------------------------------------------------
	// Validation and planning
	// ------------------------------------------------------------------------------------------

	private Plan plan(Program program, Params p) {
		Plan plan = new Plan();
		plan.program = program;
		if (!(program.getLanguage() instanceof SleighLanguage sleigh)) {
			throw McpException.unsupported("Emulation needs a SLEIGH language; " +
				program.getLanguageID() + " is not one");
		}
		plan.language = sleigh;
		Memory memory = program.getMemory();

		plan.maxSteps = p.maxSteps() == null ? DEFAULT_MAX_STEPS : p.maxSteps();
		if (plan.maxSteps < 1 || plan.maxSteps > MAX_STEPS) {
			throw McpException.invalidParameter(
				"max_steps must be between 1 and " + MAX_STEPS + " (got " + plan.maxSteps + ")");
		}
		plan.stackSize = p.stackSize() == null ? DEFAULT_STACK_SIZE : p.stackSize();
		if (plan.stackSize < MIN_STACK_SIZE || plan.stackSize > MAX_STACK_SIZE) {
			throw McpException.invalidParameter("stack_size must be between " + MIN_STACK_SIZE +
				" and " + MAX_STACK_SIZE + " (got " + plan.stackSize + ")");
		}
		plan.timeoutSeconds =
			p.timeoutSeconds() == null ? DEFAULT_TIMEOUT_SECONDS : p.timeoutSeconds();
		if (plan.timeoutSeconds < 1 || plan.timeoutSeconds > MAX_TIMEOUT_SECONDS) {
			throw McpException.invalidParameter("timeout_seconds must be between 1 and " +
				MAX_TIMEOUT_SECONDS + " (got " + plan.timeoutSeconds + ")");
		}
		plan.timeoutNanos = TimeUnit.SECONDS.toNanos(plan.timeoutSeconds);
		plan.trace = p.trace();
		plan.skipCalls = p.skipCalls();
		if (p.callReturnValue() != null && !p.callReturnValue().isBlank()) {
			plan.callReturnValue = parseInteger(p.callReturnValue(), "call_return_value");
		}

		// Entry point and instruction set.
		plan.given = parseAddress(program, p.address());
		requireMemoryAddress(plan.given, "address");
		plan.mode = CodeOperations.prepareMode(program, Mode.parse(p.mode()), plan.given);
		plan.entry = plan.mode.address();
		if (plan.mode.note() != null) {
			plan.notes.add(plan.mode.note());
		}
		Register tmode = program.getProgramContext().getRegister("TMode");
		plan.stops.addAll(stopAddresses(program, plan, p, tmode != null));

		// Program memory.
		for (MemoryBlock block : memory.getBlocks()) {
			if (block.isExternalBlock() || !block.getStart().isMemoryAddress()) {
				continue;
			}
			AddressRange range = new ghidra.program.model.address.AddressRangeImpl(block.getStart(),
				block.getEnd());
			if (block.isVolatile()) {
				plan.mmio.add(range);
				continue;
			}
			plan.allowed.add(range);
			if (block.isInitialized()) {
				plan.initialized.add(range);
			}
			if (block.isExecute()) {
				plan.executable.add(range);
			}
		}

		// Memory buffers.
		AddressSet bufferSet = new AddressSet();
		long total = 0;
		List<MemoryInput> buffers = p.memory() == null ? List.of() : p.memory();
		if (buffers.size() > MAX_MEMORY_BUFFERS) {
			throw McpException.invalidParameter(
				"memory has at most " + MAX_MEMORY_BUFFERS + " buffers (got " + buffers.size() + ")");
		}
		for (int i = 0; i < buffers.size(); i++) {
			MemoryInput in = buffers.get(i);
			if (in == null || in.address() == null || in.bytes() == null) {
				throw McpException.invalidParameter(
					"memory[" + i + "] needs an address and hex bytes");
			}
			Address address = parseAddress(program, in.address());
			requireMemoryAddress(address, "memory[" + i + "].address");
			byte[] data = parseHex(in.bytes(), "memory[" + i + "].bytes");
			total += data.length;
			if (total > MAX_MEMORY_INPUT) {
				throw McpException.invalidParameter(
					"memory buffers are limited to " + MAX_MEMORY_INPUT + " bytes in total");
			}
			Address last = lastAddress(address, data.length, "memory[" + i + "]");
			if (bufferSet.intersects(address, last)) {
				throw McpException.invalidParameter("memory[" + i + "] overlaps another buffer");
			}
			bufferSet.add(address, last);
			plan.buffers.add(new Buffer(address, data));
		}
		plan.allowed.add(bufferSet);
		plan.executable.add(bufferSet);
		plan.mmio.delete(bufferSet);

		// Stack and return sentinel: addresses that nothing else uses.
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		if (!space.isMemorySpace()) {
			throw McpException.unsupported("The default address space is not a memory space");
		}
		AddressSet used = new AddressSet(plan.allowed);
		used.add(plan.mmio);
		used.add(bufferSet);
		if (!used.isEmpty() && plan.entry.getAddressSpace() != space) {
			plan.notes.add("The entry point is not in the default address space " + space.getName());
		}
		plan.stackStart = findFreeRange(space, plan.stackSize, used);
		plan.stackEnd = plan.stackStart.add(plan.stackSize - 1L);
		used.add(plan.stackStart, plan.stackEnd);
		plan.sentinel = findFreeRange(space, (int) SENTINEL_SIZE, used);
		plan.allowed.add(plan.stackStart, plan.stackEnd);
		if (!plan.executable.contains(plan.entry)) {
			throw McpException.invalidParameter("address " + plan.entry +
				" is not in executable memory (nor in a memory buffer)");
		}

		// Registers.
		Map<String, String> registers = p.registers() == null ? Map.of() : p.registers();
		if (registers.size() > MAX_REGISTERS) {
			throw McpException.invalidParameter(
				"registers has at most " + MAX_REGISTERS + " entries (got " + registers.size() + ")");
		}
		Register pc = plan.language.getProgramCounter();
		for (Map.Entry<String, String> e : registers.entrySet()) {
			Register register = findRegister(plan.language, e.getKey());
			if (register == null) {
				throw McpException.invalidParameter("Unknown register '" + e.getKey() + "' in " +
					program.getLanguageID() + " (names are case-insensitive)");
			}
			if (register.getBaseRegister() == pc.getBaseRegister()) {
				throw McpException.invalidParameter("The program counter is set with `address`");
			}
			if (register.isProcessorContext()) {
				throw McpException.invalidParameter(register.getName() +
					" is a context register: use `mode` to choose between ARM and Thumb");
			}
			BigInteger value = parseInteger(e.getValue(), "registers." + e.getKey());
			int bits = register.getBitLength();
			BigInteger max = BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);
			BigInteger min = BigInteger.ONE.shiftLeft(bits - 1).negate();
			if (value.compareTo(min) < 0 || value.compareTo(max) > 0) {
				throw McpException.invalidParameter("value " + e.getValue() + " does not fit the " +
					bits + "-bit register " + register.getName());
			}
			plan.registers.put(register,
				value.signum() < 0 ? value.add(BigInteger.ONE.shiftLeft(bits)) : value);
		}

		// What to report.
		List<String> names = p.readRegisters();
		if (names != null) {
			if (names.size() > MAX_READ_REGISTERS) {
				throw McpException.invalidParameter(
					"read_registers has at most " + MAX_READ_REGISTERS + " entries");
			}
			plan.readRegisters = new ArrayList<>();
			for (String name : names) {
				Register register = findRegister(plan.language, name);
				if (register == null) {
					throw McpException.invalidParameter("Unknown register '" + name + "' in " +
						program.getLanguageID() + " (names are case-insensitive)");
				}
				plan.readRegisters.add(register);
			}
		}
		List<MemoryRange> ranges = p.readMemory() == null ? List.of() : p.readMemory();
		if (ranges.size() > MAX_READ_RANGES) {
			throw McpException.invalidParameter(
				"read_memory has at most " + MAX_READ_RANGES + " ranges (got " + ranges.size() + ")");
		}
		long totalRead = 0;
		for (int i = 0; i < ranges.size(); i++) {
			MemoryRange range = ranges.get(i);
			if (range == null || range.address() == null || range.length() == null) {
				throw McpException.invalidParameter(
					"read_memory[" + i + "] needs an address and a length");
			}
			if (range.length() < 1 || range.length() > MAX_READ) {
				throw McpException.invalidParameter("read_memory[" + i + "].length must be between 1 and " +
					MAX_READ + " (got " + range.length() + ")");
			}
			totalRead += range.length();
			if (totalRead > MAX_READ_TOTAL) {
				throw McpException.invalidParameter(
					"read_memory is limited to " + MAX_READ_TOTAL + " bytes in total");
			}
			Address address = parseAddress(program, range.address());
			requireMemoryAddress(address, "read_memory[" + i + "].address");
			lastAddress(address, range.length(), "read_memory[" + i + "]");
			plan.readMemory.add(new Range(address, range.length()));
		}
		return plan;
	}

	private Set<Long> stopAddresses(Program program, Plan plan, Params p, boolean thumbCapable) {
		Set<Long> stops = new LinkedHashSet<>();
		List<String> texts = new ArrayList<>();
		if (p.stopAt() != null) {
			if (p.stopAt().size() > MAX_STOP_ADDRESSES) {
				throw McpException.invalidParameter(
					"stop_at has at most " + MAX_STOP_ADDRESSES + " addresses");
			}
			texts.addAll(p.stopAt());
		}
		if (p.end() != null && !p.end().isBlank()) {
			texts.add(p.end());
		}
		for (String text : texts) {
			Address a = parseAddress(program, text);
			requireMemoryAddress(a, "stop_at");
			long offset = a.getOffset();
			// Thumb addresses often carry bit 0: instructions are always at even addresses there.
			stops.add(thumbCapable ? offset & ~1L : offset);
		}
		return stops;
	}

	private static void requireMemoryAddress(Address address, String name) {
		if (!address.isMemoryAddress()) {
			throw McpException.invalidParameter(name + " must be a memory address (got " + address + ")");
		}
	}

	private static Address lastAddress(Address address, int length, String name) {
		try {
			return address.addNoWrap(length - 1L);
		}
		catch (AddressOverflowException e) {
			throw McpException.invalidParameter(
				name + " goes past the end of the address space");
		}
	}

	/** The highest free, aligned range of {@code size} bytes in the space, not touching {@code used}. */
	private static Address findFreeRange(AddressSpace space, int size, AddressSetView used) {
		long max = space.getMaxAddress().getOffset();
		for (int i = 0; i < 4096; i++) {
			long start = (max - size + 1 - (i * 0x10000L)) & ~0xFFFL;
			if (Long.compareUnsigned(start, space.getMinAddress().getOffset()) < 0) {
				break;
			}
			Address from = space.getAddress(start);
			Address to = space.getAddress(start + size - 1L);
			if (!used.intersects(from, to)) {
				return from;
			}
		}
		throw McpException.failed("No free address range for the emulated stack in " + space.getName());
	}

	static Register findRegister(Language language, String name) {
		if (name == null || name.isBlank()) {
			return null;
		}
		String n = name.trim();
		Register exact = language.getRegister(n);
		if (exact != null) {
			return exact;
		}
		Register found = null;
		for (Register r : language.getRegisters()) {
			if (r.getName().equalsIgnoreCase(n)) {
				if (found != null && !found.equals(r)) {
					return null;
				}
				found = r;
			}
		}
		return found;
	}

	private static byte[] parseHex(String text, String name) {
		String t = text.replaceAll("[\\s,]", "");
		if (t.startsWith("0x") || t.startsWith("0X")) {
			t = t.substring(2);
		}
		if (t.isEmpty() || t.length() % 2 != 0 || !t.matches("[0-9a-fA-F]+")) {
			throw McpException.invalidParameter(
				name + " must be hex bytes such as \"48 8b 05\" (an even number of hex digits)");
		}
		byte[] out = new byte[t.length() / 2];
		for (int i = 0; i < out.length; i++) {
			out[i] = (byte) Integer.parseInt(t.substring(2 * i, 2 * i + 2), 16);
		}
		return out;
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
	// The emulation itself (dedicated thread)
	// ------------------------------------------------------------------------------------------

	/** One emulation: state, callbacks and the run loop. */
	private static final class Run implements PcodeEmulationCallbacks<byte[]> {
		private final Plan plan;
		private final Program program;
		private final Memory memory;
		private final Listing listing;
		private final SleighLanguage language;
		private final long deadline;
		private PcodeEmulator emulator;
		private PcodeThread<byte[]> thread;
		private Register linkRegister;
		private Register returnRegister;
		private boolean thumb;
		private long entrySp;
		private int steps;
		private int skipped;
		private final List<Map<String, Object>> skippedCalls = new ArrayList<>();
		private final List<Address> trace = new ArrayList<>();
		private boolean traceTruncated;

		Run(Plan plan) {
			this.plan = plan;
			this.program = plan.program;
			this.memory = program.getMemory();
			this.listing = program.getListing();
			this.language = plan.language;
			this.deadline = System.nanoTime() + plan.timeoutNanos;
		}

		Map<String, Object> execute() {
			long started = System.nanoTime();
			emulator = new PcodeEmulator(language, this);
			thread = emulator.newThread();
			setUp();

			String reason;
			Address stopAddress = null;
			String detail = null;
			String externalName = null;
			try {
				reason = loop();
			}
			catch (EmuStop stop) {
				reason = stop.reason;
				stopAddress = stop.address;
				detail = stop.getMessage();
			}
			catch (RuntimeException e) {
				EmuStop stop = findStop(e);
				if (stop != null) {
					reason = stop.reason;
					stopAddress = stop.address;
					detail = stop.getMessage();
				}
				else {
					reason = classify(e);
					detail = describe(e);
					stopAddress = thread.getCounter();
				}
			}
			if (reason.equals("external_call")) {
				externalName = pendingExternal;
				stopAddress = pendingExternalAt;
			}

			Map<String, Object> result = new LinkedHashMap<>();
			Address pc = thread.getCounter();
			result.put("stop_reason", reason);
			result.put("stop_address", stopAddress != null ? stopAddress.toString() : null);
			result.put("detail", detail);
			if (externalName != null) {
				result.put("external_function", externalName);
			}
			result.put("steps", steps);
			result.put("final_pc", pc != null ? pc.toString() : null);
			result.put("returned", reason.equals("returned"));
			result.put("elapsed_ms", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
			result.put("entry", plan.entry.toString());
			result.put("mode", plan.mode.applied() ? (thumb ? "thumb" : "arm") : null);
			result.put("stack", stackInfo());
			result.put("return_address", plan.sentinel.toString());
			result.put("registers", readRegisters());
			result.put("memory", readMemory());
			if (plan.skipCalls) {
				result.put("skipped_call_count", skipped);
				result.put("skipped_calls", skippedCalls);
			}
			if (plan.trace) {
				List<String> addresses = new ArrayList<>(trace.size());
				for (Address a : trace) {
					addresses.add(a.toString());
				}
				result.put("trace", addresses);
				result.put("trace_truncated", traceTruncated);
			}
			result.put("notes", plan.notes);
			return result;
		}

		private Map<String, Object> stackInfo() {
			Map<String, Object> stack = new LinkedHashMap<>();
			stack.put("start", plan.stackStart.toString());
			stack.put("end", plan.stackEnd.toString());
			stack.put("initial_sp", "0x" + Long.toHexString(entrySp));
			return stack;
		}

		// ---- Initial state --------------------------------------------------------------------

		private void setUp() {
			PcodeExecutorState<byte[]> shared = emulator.getSharedState();
			AddressSpace stackSpace = plan.stackStart.getAddressSpace();
			shared.setVar(stackSpace, plan.stackStart.getOffset(), plan.stackSize, true,
				new byte[plan.stackSize]);
			for (Buffer b : plan.buffers) {
				shared.setVar(b.address().getAddressSpace(), b.address().getOffset(),
					b.data().length, true, b.data());
			}

			thread.overrideCounter(plan.entry);
			Register contextRegister = language.getContextBaseRegister();
			if (contextRegister != null && contextRegister != Register.NO_CONTEXT) {
				RegisterValue base = program.getProgramContext().getDisassemblyContext(plan.entry);
				if (base != null && base.getRegister().getBaseRegister() == contextRegister) {
					thread.overrideContext(base);
				}
				if (plan.mode.context() != null) {
					thread.overrideContext(plan.mode.context());
				}
				RegisterValue tmode = thread.getContext();
				Register tmodeRegister = program.getProgramContext().getRegister("TMode");
				if (tmode != null && tmodeRegister != null) {
					RegisterValue v = tmode.getRegisterValue(tmodeRegister);
					thumb = v != null && v.hasValue() && v.getUnsignedValue().signum() != 0;
				}
			}

			CompilerSpec cspec = program.getCompilerSpec();
			Register sp = cspec.getStackPointer();
			if (sp == null || !cspec.stackGrowsNegative()) {
				throw McpException.unsupported(
					"Emulation needs a stack pointer and a stack that grows down (" +
						program.getLanguageID() + ")");
			}
			int pointerSize = program.getDefaultPointerSize();
			linkRegister = findLinkRegister(pointerSize);
			long top = plan.stackEnd.getOffset() + 1 - STACK_MARGIN;
			long stackPointer = top & ~0xFL;
			long sentinel = plan.sentinel.getOffset();
			if (linkRegister == null) {
				stackPointer -= pointerSize; // x86 style: the return address is on the stack
			}
			Map<Register, BigInteger> values = new LinkedHashMap<>();
			values.put(sp, new BigInteger(Long.toUnsignedString(stackPointer)));
			if (linkRegister != null) {
				long lr = thumb ? sentinel | 1L : sentinel;
				values.put(linkRegister, new BigInteger(Long.toUnsignedString(lr)));
			}
			values.putAll(plan.registers);
			BigInteger userSp = values.get(sp);
			entrySp = userSp.longValue();
			for (Map.Entry<Register, BigInteger> e : values.entrySet()) {
				writeRegister(e.getKey(), e.getValue());
			}
			if (linkRegister == null) {
				byte[] ret = Utils.longToBytes(sentinel, pointerSize, language.isBigEndian());
				shared.setVar(stackSpace, entrySp, pointerSize, true, ret);
			}
			returnRegister = findReturnRegister(pointerSize);
		}

		private Register findLinkRegister(int pointerSize) {
			for (String name : LINK_REGISTERS) {
				Register r = language.getRegister(name);
				if (r != null && r.getNumBytes() == pointerSize) {
					return r;
				}
			}
			return null;
		}

		private Register findReturnRegister(int pointerSize) {
			PrototypeModel model = program.getCompilerSpec().getDefaultCallingConvention();
			if (model == null) {
				return null;
			}
			try {
				VariableStorage storage = model.getReturnLocation(
					new PointerDataType(program.getDataTypeManager()), program);
				return storage != null ? storage.getRegister() : null;
			}
			catch (RuntimeException e) {
				return null;
			}
		}

		private void writeRegister(Register register, BigInteger value) {
			byte[] bytes = Utils.bigIntegerToBytes(value, register.getNumBytes(),
				language.isBigEndian());
			thread.getState().setVar(register, bytes);
		}

		// ---- Run loop -------------------------------------------------------------------------

		private String pendingExternal;
		private Address pendingExternalAt;

		private String loop() {
			long sentinel = plan.sentinel.getOffset();
			while (true) {
				Address pc = thread.getCounter();
				long offset = pc.getOffset();
				if (offset == sentinel) {
					return "returned";
				}
				if (steps > 0 && plan.stops.contains(offset)) {
					return "stop_at";
				}
				if (steps >= plan.maxSteps) {
					return "max_steps";
				}
				if (System.nanoTime() > deadline || Thread.currentThread().isInterrupted()) {
					return "timeout";
				}
				if (!plan.executable.contains(pc)) {
					throw new EmuStop("unmapped_pc", pc, plan.mmio.contains(pc)
							? "The program counter is in a peripheral (volatile) block"
							: "The program counter " + pc + " is not in executable memory");
				}
				Instruction ins = listing.getInstructionAt(pc);
				if (ins != null) {
					String callee = externalCallee(ins);
					if (callee != null) {
						if (plan.skipCalls && ins.getFlowType().isCall() && skipCall(ins, callee)) {
							continue;
						}
						pendingExternal = callee;
						pendingExternalAt = pc;
						return "external_call";
					}
				}
				else {
					String callee = externalFunctionAt(pc);
					if (callee != null) {
						pendingExternal = callee;
						pendingExternalAt = pc;
						return "external_call";
					}
				}
				if (plan.trace) {
					if (trace.size() < MAX_TRACE) {
						trace.add(pc);
					}
					else {
						traceTruncated = true;
					}
				}
				thread.stepInstruction();
				steps++;
			}
		}

		/** Skips a call to an external function: sets the return value, goes to the next instruction. */
		private boolean skipCall(Instruction ins, String callee) {
			Address next = ins.getFallThrough();
			if (next == null || returnRegister == null) {
				return false;
			}
			writeRegister(returnRegister, plan.callReturnValue.and(
				BigInteger.ONE.shiftLeft(returnRegister.getBitLength()).subtract(BigInteger.ONE)));
			if (plan.trace && trace.size() < MAX_TRACE) {
				trace.add(ins.getAddress());
			}
			skipped++;
			if (skippedCalls.size() < MAX_SKIPPED_LISTED) {
				Map<String, Object> call = new LinkedHashMap<>();
				call.put("address", ins.getAddress().toString());
				call.put("function", callee);
				skippedCalls.add(call);
			}
			thread.overrideCounter(next);
			steps++;
			return true;
		}

		// ---- External calls -------------------------------------------------------------------

		/** The external function a call or jump instruction goes to, or null. */
		private String externalCallee(Instruction ins) {
			FlowType flow = ins.getFlowType();
			if (!flow.isCall() && !flow.isJump()) {
				return null;
			}
			for (Reference ref : ins.getReferencesFrom()) {
				String name = externalTarget(ref.getToAddress());
				if (name != null) {
					return name;
				}
			}
			return null;
		}

		private String externalFunctionAt(Address address) {
			Function f = program.getFunctionManager().getFunctionAt(address);
			return f != null ? externalFunctionName(f) : null;
		}

		private static String externalFunctionName(Function f) {
			if (f.isExternal()) {
				return f.getName(true);
			}
			if (f.isThunk()) {
				Function target = f.getThunkedFunction(true);
				if (target != null && target.isExternal()) {
					return target.getName(true);
				}
			}
			return null;
		}

		private String externalTarget(Address to) {
			if (to == null) {
				return null;
			}
			if (to.isExternalAddress()) {
				Symbol symbol = program.getSymbolTable().getPrimarySymbol(to);
				return symbol != null ? symbol.getName(true) : to.toString();
			}
			Function f = program.getFunctionManager().getFunctionAt(to);
			if (f != null) {
				return externalFunctionName(f);
			}
			// A slot of an import table: a pointer that references an external location.
			Data data = listing.getDataAt(to);
			if (data != null) {
				for (Reference ref : data.getReferencesFrom()) {
					if (ref.getToAddress().isExternalAddress()) {
						Symbol symbol = program.getSymbolTable().getPrimarySymbol(ref.getToAddress());
						return symbol != null ? symbol.getName(true) : ref.getToAddress().toString();
					}
				}
			}
			return null;
		}

		// ---- Callbacks ------------------------------------------------------------------------

		@Override
		public void beforeLoad(PcodeThread<byte[]> t, PcodeOp op, AddressSpace space, byte[] offset,
				int size) {
			checkAccess(t, space, offset, size, false);
		}

		@Override
		public void beforeStore(PcodeThread<byte[]> t, PcodeOp op, AddressSpace space,
				byte[] offset, int size, byte[] value) {
			checkAccess(t, space, offset, size, true);
		}

		private void checkAccess(PcodeThread<byte[]> t, AddressSpace space, byte[] offset, int size,
				boolean write) {
			if (!space.isMemorySpace() || size <= 0) {
				return;
			}
			long start = t.getArithmetic().toLong(offset, write ? Purpose.STORE : Purpose.LOAD);
			Address from = space.getAddress(start);
			Address to;
			try {
				to = from.addNoWrap(size - 1L);
			}
			catch (AddressOverflowException e) {
				throw new EmuStop(write ? "unmapped_write" : "unmapped_read", from,
					"Access of " + size + " bytes at " + from + " goes past the end of the address space");
			}
			if (plan.allowed.contains(from, to)) {
				return;
			}
			String kind = write ? "write" : "read";
			if (plan.mmio.intersects(from, to)) {
				throw new EmuStop("mmio_" + kind, from,
					"Access to a peripheral (volatile) block: " + kind + " of " + size + " bytes at " +
						from + "; peripherals are not emulated");
			}
			throw new EmuStop("unmapped_" + kind, firstUnmapped(from, to), "Unmapped memory: " +
				kind + " of " + size + " bytes at " + from);
		}

		private Address firstUnmapped(Address from, Address to) {
			AddressSet missing = new AddressSet(from, to);
			missing.delete(plan.allowed);
			return missing.isEmpty() ? from : missing.getMinAddress();
		}

		@Override
		public <A, U> AddressSetView readUninitialized(PcodeThread<byte[]> t,
				PcodeExecutorStatePiece<A, U> piece, AddressSetView set, Reason reason) {
			AddressSet remains = null;
			for (AddressRange range : set) {
				AddressSpace space = range.getAddressSpace();
				if (space.isMemorySpace() && !space.isRegisterSpace()) {
					AddressSet part = new AddressSet(range);
					AddressSet loadable = part.intersect(plan.allowed);
					if (loadable.isEmpty()) {
						continue;
					}
					for (AddressRange r : loadable) {
						fill(piece, r);
					}
					if (remains == null) {
						remains = new AddressSet(set);
					}
					remains.delete(loadable);
				}
				else {
					// Registers and temporaries that were never written read as zero.
					fillZero(piece, range);
					if (remains == null) {
						remains = new AddressSet(set);
					}
					remains.delete(range);
				}
			}
			return remains == null ? set : remains;
		}

		/** Copies program bytes (zeros for memory without bytes) into the emulator. */
		@SuppressWarnings("unchecked")
		private <A, U> void fill(PcodeExecutorStatePiece<A, U> piece, AddressRange range) {
			PcodeExecutorStatePiece<A, byte[]> bytesPiece = (PcodeExecutorStatePiece<A, byte[]>) piece;
			AddressSpace space = range.getAddressSpace();
			long length = range.getLength();
			Address cursor = range.getMinAddress();
			while (length > 0) {
				int chunk = (int) Math.min(length, 0x10000);
				byte[] data = new byte[chunk];
				if (plan.initialized.contains(cursor, cursor.add(chunk - 1L))) {
					try {
						memory.getBytes(cursor, data);
					}
					catch (MemoryAccessException e) {
						data = new byte[chunk];
					}
				}
				else if (plan.initialized.intersects(cursor, cursor.add(chunk - 1L))) {
					// A mix of initialized and uninitialized blocks: byte by byte.
					for (int i = 0; i < chunk; i++) {
						Address a = cursor.add(i);
						if (plan.initialized.contains(a)) {
							try {
								data[i] = memory.getByte(a);
							}
							catch (MemoryAccessException e) {
								data[i] = 0;
							}
						}
					}
				}
				bytesPiece.setVarInternal(space, cursor.getOffset(), chunk, data);
				length -= chunk;
				if (length > 0) {
					cursor = cursor.add(chunk);
				}
			}
		}

		@SuppressWarnings("unchecked")
		private <A, U> void fillZero(PcodeExecutorStatePiece<A, U> piece, AddressRange range) {
			PcodeExecutorStatePiece<A, byte[]> bytesPiece = (PcodeExecutorStatePiece<A, byte[]>) piece;
			bytesPiece.setVarInternal(range.getAddressSpace(), range.getMinAddress().getOffset(),
				(int) range.getLength(), new byte[(int) range.getLength()]);
		}

		// ---- Errors ---------------------------------------------------------------------------

		private static EmuStop findStop(Throwable t) {
			for (Throwable c = t; c != null; c = c.getCause()) {
				if (c instanceof EmuStop s) {
					return s;
				}
				if (c.getCause() == c) {
					break;
				}
			}
			return null;
		}

		private static String classify(Throwable t) {
			for (Throwable c = t; c != null; c = c.getCause()) {
				if (c instanceof DecodePcodeExecutionException) {
					return "invalid_instruction";
				}
				if (c instanceof InterruptPcodeExecutionException) {
					return "interrupt";
				}
				if (c instanceof AccessPcodeExecutionException) {
					return "memory_error";
				}
				if (c instanceof SleighLinkException) {
					String message = String.valueOf(c.getMessage());
					return INTERRUPT_USEROP.matcher(message).find() ? "interrupt" : "unimplemented";
				}
				if (c.getCause() == c) {
					break;
				}
			}
			return "emulation_error";
		}

		private static String describe(Throwable t) {
			for (Throwable c = t; c != null; c = c.getCause()) {
				if (c instanceof SleighLinkException) {
					String message = String.valueOf(c.getMessage());
					int end = message.indexOf("' is not in the library");
					int start = message.indexOf("userop '");
					if (start >= 0 && end > start) {
						return "The instruction uses the p-code userop '" +
							message.substring(start + 8, end) +
							"' (system call, interrupt, coprocessor or other processor-specific " +
							"operation), which is not emulated";
					}
				}
				if (c.getCause() == c) {
					break;
				}
			}
			Throwable root = t;
			while (root.getCause() != null && root.getCause() != root) {
				root = root.getCause();
			}
			String message = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
			if (root != t && root.getMessage() != null && !message.contains(root.getMessage())) {
				message += " (" + root.getMessage() + ")";
			}
			return message;
		}

		// ---- Results --------------------------------------------------------------------------

		private Map<String, String> readRegisters() {
			List<Register> registers = plan.readRegisters != null ? plan.readRegisters
					: defaultRegisters();
			Map<String, String> out = new LinkedHashMap<>();
			for (Register register : registers) {
				try {
					byte[] bytes = thread.getState().getVar(register, Reason.INSPECT);
					BigInteger value = Utils.bytesToBigInteger(bytes, register.getNumBytes(),
						language.isBigEndian(), false);
					out.put(register.getName(), "0x" +
						String.format("%0" + (register.getNumBytes() * 2) + "x", value));
				}
				catch (RuntimeException e) {
					out.put(register.getName(), null);
				}
			}
			return out;
		}

		/** Program counter, stack and link registers, argument, return and callee-saved registers. */
		private List<Register> defaultRegisters() {
			int pointerSize = program.getDefaultPointerSize();
			Set<Register> set = new LinkedHashSet<>();
			set.add(language.getProgramCounter());
			CompilerSpec cspec = program.getCompilerSpec();
			if (cspec.getStackPointer() != null) {
				set.add(cspec.getStackPointer());
			}
			if (linkRegister != null) {
				set.add(linkRegister);
			}
			PrototypeModel model = cspec.getDefaultCallingConvention();
			if (model != null) {
				try {
					// Where a function with pointer-sized parameters receives them and returns.
					DataType pointer = new PointerDataType(program.getDataTypeManager());
					DataType[] types = new DataType[9];
					java.util.Arrays.fill(types, pointer);
					for (VariableStorage storage : model.getStorageLocations(program, types, false)) {
						if (storage != null && storage.getRegister() != null) {
							set.add(storage.getRegister());
						}
					}
				}
				catch (RuntimeException e) {
					// keep what we have
				}
				if (returnRegister != null) {
					set.add(returnRegister);
				}
				Varnode[] unaffected = model.getUnaffectedList();
				if (unaffected != null) {
					for (Varnode v : unaffected) {
						Register r = program.getRegister(v);
						if (r != null && r.getNumBytes() == pointerSize &&
							!r.getName().contains("OFFSET")) {
							set.add(r.getBaseRegister());
						}
					}
				}
			}
			List<Register> list = new ArrayList<>();
			for (Register r : set) {
				if (r != null && !r.isProcessorContext() && !r.isHidden() &&
					!r.isVectorRegister() && !r.getBaseRegister().isVectorRegister() &&
					r.getNumBytes() <= pointerSize) {
					list.add(r);
				}
			}
			return list;
		}

		private List<Map<String, Object>> readMemory() {
			List<Map<String, Object>> out = new ArrayList<>();
			for (Range range : plan.readMemory) {
				Map<String, Object> entry = new LinkedHashMap<>();
				entry.put("address", range.address().toString());
				entry.put("length", range.length());
				Address last = range.address().add(range.length() - 1L);
				if (!plan.allowed.contains(range.address(), last)) {
					AddressSet missing = new AddressSet(range.address(), last);
					missing.delete(plan.allowed);
					entry.put("bytes", null);
					entry.put("ascii", null);
					entry.put("error", "Unmapped memory from " + missing.getMinAddress());
					out.add(entry);
					continue;
				}
				byte[] data = thread.getState().getVar(range.address().getAddressSpace(),
					range.address().getOffset(), range.length(), true, Reason.INSPECT);
				StringBuilder hex = new StringBuilder(data.length * 2);
				StringBuilder ascii = new StringBuilder(data.length);
				for (byte b : data) {
					hex.append(String.format("%02x", b & 0xFF));
					ascii.append(b >= 0x20 && b < 0x7F ? (char) b : '.');
				}
				entry.put("bytes", hex.toString());
				entry.put("ascii", ascii.toString());
				entry.put("error", null);
				out.add(entry);
			}
			return out;
		}
	}

	/** The set of stop reasons, documented for clients. */
	public static Set<String> stopReasons() {
		return new HashSet<>(List.of("returned", "stop_at", "max_steps", "timeout", "external_call",
			"unmapped_read", "unmapped_write", "mmio_read", "mmio_write", "unmapped_pc",
			"invalid_instruction", "interrupt", "unimplemented", "memory_error",
			"emulation_error"));
	}
}
