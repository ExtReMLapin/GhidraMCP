package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;
import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.str;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.lauriewired.ghidramcp.core.GhidraAnalysisService.WriteExecutor;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.EquateReference;
import ghidra.program.model.symbol.EquateTable;

/** Bookmarks (notes pinned to addresses) and equates (names for constants in operands). */
public class AnnotationOperations {

	public static final int MAX_BOOKMARK_CATEGORY_LENGTH = 64;
	public static final int MAX_BOOKMARK_COMMENT_LENGTH = 1024;
	public static final int MAX_EQUATE_NAME_LENGTH = 128;
	/** Reference locations listed per equate. */
	public static final int MAX_EQUATE_REFERENCES = 32;

	/** The bookmark types Ghidra always provides; others are accepted if the program defines them. */
	private static final List<String> STANDARD_TYPES =
		List.of("Note", "Info", "Warning", "Error", "Analysis");

	public record BookmarkInfo(String address, String type, String category, String comment) {
	}

	public record BookmarkSet(BookmarkInfo bookmark, boolean created, String previousComment) {
	}

	public record EquateRefInfo(String address, int operandIndex) {
	}

	/** {@code value} is the signed value, {@code valueHex} the same in hex (sign kept). */
	public record EquateInfo(String name, long value, String valueHex, int referenceCount,
			List<EquateRefInfo> references, boolean referencesTruncated) {
	}

	public record EquateSet(String address, int operandIndex, String name, long value,
			String valueHex, boolean equateCreated, boolean referenceCreated,
			String replacedEquate, int referenceCount) {
	}

	public record EquateCleared(String address, int operandIndex, List<String> removed,
			List<String> equatesDeleted) {
	}

	private final Transactions transactions;

	public AnnotationOperations(WriteExecutor writeExecutor) {
		this.transactions = new Transactions(writeExecutor);
	}

	// ------------------------------------------------------------------------------------------
	// Bookmarks
	// ------------------------------------------------------------------------------------------

	/** Bookmarks in address order, optionally of one type and/or one exact category. */
	public Page<BookmarkInfo> listBookmarks(Program program, String type, String category,
			int offset, int limit) {
		BookmarkManager bm = program.getBookmarkManager();
		String canonical = type == null || type.isBlank() ? null : canonicalType(bm, type);
		Iterator<Bookmark> it = canonical == null ? bm.getBookmarksIterator()
				: bm.getBookmarksIterator(canonical);
		List<Bookmark> all = new ArrayList<>();
		while (it.hasNext()) {
			Bookmark b = it.next();
			if (category == null || category.isEmpty() || category.equals(b.getCategory())) {
				all.add(b);
			}
		}
		all.sort(Comparator.comparing(Bookmark::getAddress)
				.thenComparing(Bookmark::getTypeString)
				.thenComparing(Bookmark::getCategory));
		Page.Builder<BookmarkInfo> page = new Page.Builder<>(offset, limit);
		for (Bookmark b : all) {
			page.offer(() -> bookmarkInfo(b));
		}
		return page.build();
	}

	/**
	 * Sets the bookmark identified by address, type and category: replaces its comment if it
	 * exists, creates it otherwise. The address must be in memory.
	 */
	public BookmarkSet setBookmark(Program program, String address, String type, String category,
			String comment) {
		Address addr = parseAddress(program, address);
		requireMemory(program, addr);
		BookmarkManager bm = program.getBookmarkManager();
		String canonical = canonicalType(bm, type);
		String cat = cleanCategory(category);
		if (comment == null) {
			throw McpException.missingParameter("comment");
		}
		if (comment.length() > MAX_BOOKMARK_COMMENT_LENGTH) {
			throw McpException.invalidParameter("comment is " + comment.length() +
				" characters long; the maximum is " + MAX_BOOKMARK_COMMENT_LENGTH);
		}
		Bookmark existing = bm.getBookmark(addr, canonical, cat);
		String previous = existing != null ? existing.getComment() : null;
		return transactions.write(program, "Set bookmark", () -> {
			Bookmark b = bm.setBookmark(addr, canonical, cat, comment);
			return new BookmarkSet(bookmarkInfo(b), existing == null, previous);
		});
	}

	/** Deletes the bookmark identified by address, type and category; NOT_FOUND if none. */
	public BookmarkInfo deleteBookmark(Program program, String address, String type,
			String category) {
		Address addr = parseAddress(program, address);
		BookmarkManager bm = program.getBookmarkManager();
		String canonical = canonicalType(bm, type);
		String cat = cleanCategory(category);
		Bookmark existing = bm.getBookmark(addr, canonical, cat);
		if (existing == null) {
			List<String> there = new ArrayList<>();
			for (Bookmark b : bm.getBookmarks(addr)) {
				there.add(b.getTypeString() + "/" + b.getCategory());
			}
			throw McpException.notFound("No " + canonical + " bookmark with category '" + cat +
				"' at " + addr + (there.isEmpty() ? " (there is no bookmark at all at that address)"
						: "; bookmarks there (type/category): " + String.join(", ", there)));
		}
		BookmarkInfo info = bookmarkInfo(existing);
		return transactions.write(program, "Delete bookmark", () -> {
			bm.removeBookmark(existing);
			return info;
		});
	}

	private static BookmarkInfo bookmarkInfo(Bookmark b) {
		return new BookmarkInfo(str(b.getAddress()), b.getTypeString(), b.getCategory(),
			b.getComment());
	}

	private static String cleanCategory(String category) {
		String c = category == null ? "" : category;
		if (c.length() > MAX_BOOKMARK_CATEGORY_LENGTH) {
			throw McpException.invalidParameter("category is " + c.length() +
				" characters long; the maximum is " + MAX_BOOKMARK_CATEGORY_LENGTH);
		}
		return c;
	}

	/** The exact spelling of a bookmark type (case-insensitive lookup) or INVALID_PARAMETER. */
	private static String canonicalType(BookmarkManager bm, String type) {
		if (type == null || type.isBlank()) {
			throw McpException.missingParameter("type");
		}
		Set<String> known = new LinkedHashSet<>(STANDARD_TYPES);
		for (BookmarkType t : bm.getBookmarkTypes()) {
			known.add(t.getTypeString());
		}
		for (String k : known) {
			if (k.equalsIgnoreCase(type.trim())) {
				return k;
			}
		}
		throw McpException.invalidParameter(
			"Unknown bookmark type '" + type + "'; use one of: " + String.join(", ", known));
	}

	// ------------------------------------------------------------------------------------------
	// Equates
	// ------------------------------------------------------------------------------------------

	/**
	 * Equates sorted by name: all of the program, or only the ones applied at {@code address} (any
	 * operand; each equate then lists just its references at that address).
	 */
	public Page<EquateInfo> listEquates(Program program, String address, int offset, int limit) {
		EquateTable et = program.getEquateTable();
		List<EquateInfo> all = new ArrayList<>();
		if (address != null && !address.isBlank()) {
			Address addr = parseAddress(program, address);
			requireMemory(program, addr);
			for (Equate e : et.getEquates(addr)) {
				all.add(equateInfo(e, addr));
			}
		}
		else {
			Iterator<Equate> it = et.getEquates();
			while (it.hasNext()) {
				all.add(equateInfo(it.next(), null));
			}
		}
		all.sort(Comparator.comparing(EquateInfo::name).thenComparingLong(EquateInfo::value));
		return Page.of(all, offset, limit);
	}

	private static EquateInfo equateInfo(Equate e, Address at) {
		List<EquateReference> refs = at == null ? List.of(e.getReferences()) : e.getReferences(at);
		List<EquateRefInfo> list = new ArrayList<>();
		for (EquateReference r : refs) {
			if (list.size() >= MAX_EQUATE_REFERENCES) {
				break;
			}
			list.add(new EquateRefInfo(str(r.getAddress()), r.getOpIndex()));
		}
		list.sort(Comparator.comparing(EquateRefInfo::address)
				.thenComparingInt(EquateRefInfo::operandIndex));
		return new EquateInfo(e.getName(), e.getValue(), hexSigned(e.getValue()),
			e.getReferenceCount(), list, refs.size() > list.size());
	}

	private static String hexSigned(long value) {
		return value < 0 ? "-0x" + Long.toHexString(-value) : "0x" + Long.toHexString(value);
	}

	/**
	 * Applies the equate {@code name} (created with {@code value} if it does not exist) to an
	 * operand that holds that scalar. An existing equate of the same name must have the same value
	 * (NAME_CONFLICT otherwise). Another equate already applied to that operand and value is
	 * replaced. Repeating the call changes nothing.
	 */
	public EquateSet setEquate(Program program, String address, int operandIndex, String name,
			String valueText) {
		if (name == null || name.isBlank()) {
			throw McpException.missingParameter("name");
		}
		String equateName = name.trim();
		if (equateName.length() > MAX_EQUATE_NAME_LENGTH) {
			throw McpException.invalidParameter("name is " + equateName.length() +
				" characters long; the maximum is " + MAX_EQUATE_NAME_LENGTH);
		}
		long value = ToolArgs.parseBits64(valueText, "value");
		Address addr = parseAddress(program, address);
		CodeUnit cu = codeUnitStart(program, addr);
		checkOperand(cu, operandIndex);
		if (!operandHasScalar(cu, operandIndex, value)) {
			throw McpException.invalidParameter("Operand " + operandIndex + " at " + addr +
				" has no scalar with value " + valueText.trim() + " (" + describeScalars(cu,
					operandIndex) + "); an equate would never show there");
		}
		EquateTable et = program.getEquateTable();
		Equate same = et.getEquate(equateName);
		if (same != null && same.getValue() != value) {
			throw McpException.conflict("An equate named '" + equateName + "' already exists with " +
				"value " + hexSigned(same.getValue()) + ", not " + hexSigned(value));
		}
		Equate current = et.getEquate(addr, operandIndex, value);
		if (current != null && current.getName().equals(equateName)) {
			return new EquateSet(str(addr), operandIndex, equateName, value, hexSigned(value), false,
				false, null, current.getReferenceCount());
		}
		return transactions.write(program, "Set equate", () -> {
			String replaced = null;
			if (current != null) {
				replaced = current.getName();
				current.removeReference(addr, operandIndex);
				if (current.getReferenceCount() == 0) {
					et.removeEquate(current.getName());
				}
			}
			Equate equate = same;
			boolean created = false;
			if (equate == null) {
				equate = et.createEquate(equateName, value);
				created = true;
			}
			equate.addReference(addr, operandIndex);
			return new EquateSet(str(addr), operandIndex, equateName, value, hexSigned(value),
				created, true, replaced, equate.getReferenceCount());
		});
	}

	/**
	 * Removes the equate(s) applied to one operand ({@code name} narrows it to one); an equate left
	 * without references is deleted from the table. NOT_FOUND if the operand has none.
	 */
	public EquateCleared clearEquate(Program program, String address, int operandIndex,
			String name) {
		Address addr = parseAddress(program, address);
		requireMemory(program, addr);
		EquateTable et = program.getEquateTable();
		String only = name == null || name.isBlank() ? null : name.trim();
		List<Equate> targets = new ArrayList<>();
		List<String> present = new ArrayList<>();
		for (Equate e : et.getEquates(addr)) {
			for (EquateReference r : e.getReferences(addr)) {
				present.add(e.getName() + "@operand" + r.getOpIndex());
				if (r.getOpIndex() == operandIndex && (only == null || only.equals(e.getName()))) {
					targets.add(e);
				}
			}
		}
		if (targets.isEmpty()) {
			throw McpException.notFound("No equate" + (only != null ? " '" + only + "'" : "") +
				" on operand " + operandIndex + " at " + addr + (present.isEmpty() ? ""
						: "; equates at that address: " + String.join(", ", present)));
		}
		return transactions.write(program, "Clear equate", () -> {
			List<String> removed = new ArrayList<>();
			List<String> deleted = new ArrayList<>();
			for (Equate e : targets) {
				e.removeReference(addr, operandIndex);
				removed.add(e.getName());
				if (e.getReferenceCount() == 0 && et.removeEquate(e.getName())) {
					deleted.add(e.getName());
				}
			}
			return new EquateCleared(str(addr), operandIndex, removed, deleted);
		});
	}

	private static CodeUnit codeUnitStart(Program program, Address addr) {
		requireMemory(program, addr);
		CodeUnit cu = program.getListing().getCodeUnitContaining(addr);
		if (cu == null) {
			throw McpException.notFound("No code unit at " + addr);
		}
		if (!cu.getMinAddress().equals(addr)) {
			throw McpException.invalidParameter(
				addr + " is inside the code unit that starts at " + cu.getMinAddress() +
					"; use its first address");
		}
		return cu;
	}

	private static void checkOperand(CodeUnit cu, int operandIndex) {
		if (operandIndex < 0 || operandIndex >= cu.getNumOperands()) {
			throw McpException.invalidParameter("operand_index " + operandIndex + " is invalid at " +
				cu.getMinAddress() + " (the code unit has " + cu.getNumOperands() + " operand(s))");
		}
	}

	private static List<Scalar> scalars(CodeUnit cu, int operandIndex) {
		List<Scalar> list = new ArrayList<>();
		if (cu instanceof Instruction ins) {
			for (Object o : ins.getOpObjects(operandIndex)) {
				if (o instanceof Scalar s) {
					list.add(s);
				}
			}
		}
		else {
			Scalar s = cu.getScalar(operandIndex);
			if (s != null) {
				list.add(s);
			}
		}
		return list;
	}

	private static boolean operandHasScalar(CodeUnit cu, int operandIndex, long bits) {
		for (Scalar s : scalars(cu, operandIndex)) {
			if (s.getSignedValue() == bits || s.getUnsignedValue() == bits) {
				return true;
			}
		}
		return false;
	}

	private static String describeScalars(CodeUnit cu, int operandIndex) {
		List<Scalar> list = scalars(cu, operandIndex);
		if (list.isEmpty()) {
			return "it has no scalar";
		}
		List<String> values = new ArrayList<>();
		for (Scalar s : list) {
			values.add(hexSigned(s.getSignedValue()));
		}
		return "scalars there: " + String.join(", ", values);
	}

	private static void requireMemory(Program program, Address addr) {
		if (!program.getMemory().contains(addr)) {
			throw McpException.notFound("No memory at " + addr);
		}
	}
}
