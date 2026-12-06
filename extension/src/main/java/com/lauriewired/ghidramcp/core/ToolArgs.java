package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;

import java.math.BigInteger;
import java.util.Locale;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;

/** Argument parsing shared by the second batch of reverse-engineering tools. */
final class ToolArgs {

	private static final Pattern POSITIONAL_PERMISSIONS = Pattern.compile("[r-][w-][x-]");
	private static final Pattern LETTER_PERMISSIONS = Pattern.compile("r?w?x?");
	private static final BigInteger MIN_64 = BigInteger.ONE.shiftLeft(63).negate();
	private static final BigInteger MAX_U64 = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

	private ToolArgs() {
	}

	/** A decimal or 0x-prefixed hex integer (optionally negative) of any size. */
	static BigInteger parseInteger(String text, String name) {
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

	/** An integer that must lie in [min, max]. */
	static long parseLong(String text, String name, long min, long max) {
		BigInteger v = parseInteger(text, name);
		if (v.compareTo(BigInteger.valueOf(min)) < 0 || v.compareTo(BigInteger.valueOf(max)) > 0) {
			throw McpException.invalidParameter(
				name + " must be between " + min + " and " + max + " (got " + text.trim() + ")");
		}
		return v.longValue();
	}

	/**
	 * A 64-bit value, signed or unsigned (-2^63 to 2^64-1), as the two's complement long that holds
	 * the same bits.
	 */
	static long parseBits64(String text, String name) {
		BigInteger v = parseInteger(text, name);
		if (v.compareTo(MIN_64) < 0 || v.compareTo(MAX_U64) > 0) {
			throw McpException.invalidParameter(
				name + " must fit in 64 bits (-2^63 to 2^64-1), got " + text.trim());
		}
		return v.longValue();
	}

	/**
	 * Read/write/execute flags from "r-x" (three positions) or from the letters present ("rx",
	 * "rw", "r"). Returns {read, write, execute}.
	 */
	static boolean[] parsePermissions(String text) {
		if (text == null || text.isBlank()) {
			throw McpException.missingParameter("permissions");
		}
		String t = text.trim().toLowerCase(Locale.ROOT);
		if (POSITIONAL_PERMISSIONS.matcher(t).matches() || LETTER_PERMISSIONS.matcher(t).matches()) {
			return new boolean[] { t.contains("r"), t.contains("w"), t.contains("x") };
		}
		throw McpException.invalidParameter("permissions must be like 'r-x', 'rw-', 'rwx' or '---' " +
			"(or the letters r, w, x in that order, e.g. 'rx'); got '" + text + "'");
	}

	static String permissionsText(boolean read, boolean write, boolean execute) {
		return (read ? "r" : "-") + (write ? "w" : "-") + (execute ? "x" : "-");
	}

	/**
	 * The addresses between optional inclusive start and end (the whole memory if none is given)
	 * as an address set. A missing bound extends to the start or end of the other bound's space.
	 */
	static AddressSet scope(Program program, String start, String end) {
		boolean hasStart = start != null && !start.isBlank();
		boolean hasEnd = end != null && !end.isBlank();
		if (!hasStart && !hasEnd) {
			return new AddressSet(program.getMemory());
		}
		Address from = hasStart ? parseAddress(program, start) : null;
		Address to = hasEnd ? parseAddress(program, end) : null;
		if (from == null) {
			from = to.getAddressSpace().getMinAddress();
		}
		if (to == null) {
			to = from.getAddressSpace().getMaxAddress();
		}
		if (!from.getAddressSpace().equals(to.getAddressSpace())) {
			throw McpException.invalidParameter("start and end must be in the same address space");
		}
		if (from.compareTo(to) > 0) {
			throw McpException.invalidParameter("start (" + from + ") is after end (" + to + ")");
		}
		return new AddressSet(from, to);
	}
}
