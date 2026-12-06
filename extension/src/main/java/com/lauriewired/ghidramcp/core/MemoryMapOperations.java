package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.str;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import com.lauriewired.ghidramcp.core.GhidraAnalysisService.WriteExecutor;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;

/**
 * The memory map and what the loader recorded about it: creating blocks and changing their
 * permissions (to map RAM, MMIO or ROM into a raw firmware), the image base, relocations and entry
 * points.
 */
public class MemoryMapOperations {

	/** Bytes an initialized block may hold (they are stored in the database). */
	public static final long MAX_INITIALIZED_BLOCK_SIZE = 16L * 1024 * 1024;
	/** Size of an uninitialized block (it stores nothing: peripheral windows can be large). */
	public static final long MAX_UNINITIALIZED_BLOCK_SIZE = 1L << 30;
	public static final int MAX_BLOCK_NAME_LENGTH = 64;
	/** Relocation values listed per relocation. */
	public static final int MAX_RELOCATION_VALUES = 16;

	public record BlockInfo(String name, String start, String end, long size, String permissions,
			boolean initialized, boolean isVolatile) {
	}

	public record BlockPermissionsSet(String name, String start, String end,
			String previousPermissions, String permissions, boolean previousVolatile,
			boolean isVolatile, boolean changed) {
	}

	/**
	 * Result of set_image_base. Every address of the program (blocks, code, symbols) moved by
	 * {@code delta} (new minus old image base, signed hex) when {@code changed}.
	 */
	public record ImageBaseSet(String previousImageBase, String imageBase, String delta,
			boolean changed) {
	}

	public record RelocationInfo(String address, int type, String status, List<String> values,
			String bytes, int length, String symbolName) {
	}

	public record EntryPointInfo(String address, String name, String namespace, String symbolType,
			boolean isFunction, String source) {
	}

	private final Transactions transactions;

	public MemoryMapOperations(WriteExecutor writeExecutor) {
		this.transactions = new Transactions(writeExecutor);
	}

	// ------------------------------------------------------------------------------------------
	// Memory blocks
	// ------------------------------------------------------------------------------------------

	/**
	 * Creates a block of {@code size} bytes at {@code start}: initialized (stored, filled with
	 * {@code fillByte}, default 0) or uninitialized (no bytes: typical for MMIO). Refused if its
	 * name is in use or it overlaps a block (CONFLICT lists it). The block is not an overlay.
	 */
	public BlockInfo createMemoryBlock(Program program, String name, String start, String size,
			String permissions, boolean initialized, String fillByte, boolean isVolatile) {
		String blockName = cleanBlockName(name);
		Address addr = parseAddress(program, start);
		AddressSpace space = addr.getAddressSpace();
		if (!space.isMemorySpace() || space.isOverlaySpace()) {
			throw McpException.invalidParameter("Memory blocks can only be created in a plain " +
				"memory address space (not an overlay, register or stack space); " + addr +
				" is in '" + space.getName() + "'");
		}
		long max = initialized ? MAX_INITIALIZED_BLOCK_SIZE : MAX_UNINITIALIZED_BLOCK_SIZE;
		long length = ToolArgs.parseLong(size, "size", 1, max);
		boolean[] rwx = ToolArgs.parsePermissions(permissions);
		byte fill = 0;
		if (fillByte != null && !fillByte.isBlank()) {
			if (!initialized) {
				throw McpException.invalidParameter(
					"fill_byte only applies to initialized blocks (initialized is false)");
			}
			fill = (byte) ToolArgs.parseLong(fillByte, "fill_byte", 0, 255);
		}
		Address last;
		try {
			last = addr.addNoWrap(length - 1);
		}
		catch (AddressOverflowException e) {
			throw McpException.invalidParameter("start + size goes past the end of the address " +
				"space: a block of " + length + " bytes does not fit at " + addr);
		}
		Memory memory = program.getMemory();
		if (memory.getBlock(blockName) != null) {
			throw McpException.conflict("A memory block named '" + blockName + "' already exists");
		}
		AddressSet wanted = new AddressSet(addr, last);
		for (MemoryBlock b : memory.getBlocks()) {
			if (wanted.intersects(b.getStart(), b.getEnd())) {
				throw McpException.mismatch("The range " + addr + ".." + last + " overlaps block '" +
					b.getName() + "' (" + b.getStart() + ".." + b.getEnd() + "); nothing was created");
			}
		}
		byte fillValue = fill;
		return transactions.write(program, "Create memory block", () -> {
			MemoryBlock block;
			try {
				block = initialized
						? memory.createInitializedBlock(blockName, addr, length, fillValue,
							TaskMonitor.DUMMY, false)
						: memory.createUninitializedBlock(blockName, addr, length, false);
			}
			catch (MemoryConflictException e) {
				throw McpException.mismatch(e.getMessage());
			}
			catch (AddressOverflowException e) {
				throw McpException.invalidParameter(e.getMessage());
			}
			block.setPermissions(rwx[0], rwx[1], rwx[2]);
			block.setVolatile(isVolatile);
			return blockInfo(block);
		});
	}

	/**
	 * Changes the read/write/execute flags of the block called {@code name} and/or its volatile
	 * flag (MMIO: the decompiler then does not assume the memory keeps its value). At least one of
	 * the two is required; the other keeps its value.
	 */
	public BlockPermissionsSet setBlockPermissions(Program program, String name,
			String permissions, Boolean isVolatile) {
		if (name == null || name.isBlank()) {
			throw McpException.missingParameter("name");
		}
		boolean hasPermissions = permissions != null && !permissions.isBlank();
		if (!hasPermissions && isVolatile == null) {
			throw McpException.invalidParameter("Give permissions and/or volatile");
		}
		boolean[] wanted = hasPermissions ? ToolArgs.parsePermissions(permissions) : null;
		MemoryBlock block = program.getMemory().getBlock(name.trim());
		if (block == null) {
			throw McpException.notFound("No memory block named '" + name.trim() + "'; " +
				"list them with list_segments");
		}
		String before = ToolArgs.permissionsText(block.isRead(), block.isWrite(), block.isExecute());
		boolean volatileBefore = block.isVolatile();
		return transactions.write(program, "Set block permissions", () -> {
			if (wanted != null) {
				block.setPermissions(wanted[0], wanted[1], wanted[2]);
			}
			if (isVolatile != null) {
				block.setVolatile(isVolatile);
			}
			String after =
				ToolArgs.permissionsText(block.isRead(), block.isWrite(), block.isExecute());
			return new BlockPermissionsSet(block.getName(), str(block.getStart()),
				str(block.getEnd()), before, after, volatileBefore, block.isVolatile(),
				!before.equals(after) || volatileBefore != block.isVolatile());
		});
	}

	private static BlockInfo blockInfo(MemoryBlock b) {
		return new BlockInfo(b.getName(), str(b.getStart()), str(b.getEnd()), b.getSize(),
			ToolArgs.permissionsText(b.isRead(), b.isWrite(), b.isExecute()), b.isInitialized(),
			b.isVolatile());
	}

	private static String cleanBlockName(String name) {
		if (name == null || name.isBlank()) {
			throw McpException.missingParameter("name");
		}
		String n = name.trim();
		if (n.length() > MAX_BLOCK_NAME_LENGTH) {
			throw McpException.invalidParameter(
				"name is " + n.length() + " characters long; the maximum is " + MAX_BLOCK_NAME_LENGTH);
		}
		for (int i = 0; i < n.length(); i++) {
			if (Character.isISOControl(n.charAt(i))) {
				throw McpException.invalidParameter("name contains a control character");
			}
		}
		return n;
	}

	// ------------------------------------------------------------------------------------------
	// Image base
	// ------------------------------------------------------------------------------------------

	/**
	 * Rebases the program: every block, instruction, symbol and reference moves by the difference
	 * between the new and the old image base (as in the Memory Map window). The address must be in
	 * the default address space. Setting the current value does nothing.
	 */
	public ImageBaseSet setImageBase(Program program, String address) {
		Address base = parseAddress(program, address);
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		if (!base.getAddressSpace().equals(space)) {
			throw McpException.invalidParameter("The image base must be in the default address " +
				"space '" + space.getName() + "' (got " + base + ")");
		}
		Address old = program.getImageBase();
		if (old.equals(base)) {
			return new ImageBaseSet(str(old), str(old), "0x0", false);
		}
		BigInteger delta = unsigned(base).subtract(unsigned(old));
		BigInteger spaceMax = unsigned(space.getMaxAddress());
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			if (!b.getStart().getAddressSpace().equals(space)) {
				continue;
			}
			BigInteger first = unsigned(b.getStart()).add(delta);
			BigInteger last = unsigned(b.getEnd()).add(delta);
			if (first.signum() < 0 || last.compareTo(spaceMax) > 0) {
				throw McpException.invalidParameter("Rebasing to " + base + " would move block '" +
					b.getName() + "' (" + b.getStart() + ".." + b.getEnd() +
					") out of the address space; nothing was changed");
			}
		}
		return transactions.write(program, "Set image base", () -> {
			try {
				program.setImageBase(base, true);
			}
			catch (AddressOverflowException e) {
				throw McpException.invalidParameter("Rebasing to " + base +
					" would move memory past the end of the address space; nothing was changed");
			}
			catch (IllegalStateException e) {
				throw McpException.mismatch("The image base cannot be changed: " + e.getMessage());
			}
			return new ImageBaseSet(str(old), str(program.getImageBase()),
				(delta.signum() < 0 ? "-0x" + delta.negate().toString(16) : "0x" + delta.toString(16)),
				true);
		});
	}

	private static BigInteger unsigned(Address addr) {
		BigInteger v = BigInteger.valueOf(addr.getOffset());
		return v.signum() < 0 ? v.add(BigInteger.ONE.shiftLeft(64)) : v;
	}

	// ------------------------------------------------------------------------------------------
	// Relocations and entry points
	// ------------------------------------------------------------------------------------------

	/** The relocation table the loader recorded, in address order (empty for most raw blobs). */
	public Page<RelocationInfo> listRelocations(Program program, int offset, int limit) {
		Page.Builder<RelocationInfo> page = new Page.Builder<>(offset, limit);
		Iterator<Relocation> it = program.getRelocationTable().getRelocations();
		while (it.hasNext()) {
			Relocation r = it.next();
			page.offer(() -> relocationInfo(r));
		}
		return page.build();
	}

	private static RelocationInfo relocationInfo(Relocation r) {
		List<String> values = new ArrayList<>();
		long[] raw = r.getValues();
		if (raw != null) {
			for (int i = 0; i < raw.length && i < MAX_RELOCATION_VALUES; i++) {
				values.add("0x" + Long.toHexString(raw[i]));
			}
		}
		byte[] bytes = r.getBytes();
		return new RelocationInfo(str(r.getAddress()), r.getType(), r.getStatus().name(), values,
			bytes == null ? null : GhidraAnalysisService.hex(bytes), r.getLength(),
			r.getSymbolName());
	}

	/**
	 * The external entry points (what list_exports calls exports) with the kind of symbol and
	 * whether a function was created there.
	 */
	public Page<EntryPointInfo> listEntryPoints(Program program, int offset, int limit) {
		SymbolTable st = program.getSymbolTable();
		Page.Builder<EntryPointInfo> page = new Page.Builder<>(offset, limit);
		ghidra.program.model.address.AddressIterator it = st.getExternalEntryPointIterator();
		while (it.hasNext()) {
			Address addr = it.next();
			page.offer(() -> {
				Symbol s = st.getPrimarySymbol(addr);
				Function f = program.getFunctionManager().getFunctionAt(addr);
				return new EntryPointInfo(str(addr), s != null ? s.getName() : null,
					s != null && !s.getParentNamespace().isGlobal()
							? s.getParentNamespace().getName(true)
							: null,
					s != null ? s.getSymbolType().toString() : null, f != null,
					s != null ? s.getSource().name() : null);
			});
		}
		return page.build();
	}
}
