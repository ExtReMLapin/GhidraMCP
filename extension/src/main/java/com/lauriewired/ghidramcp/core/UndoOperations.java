package com.lauriewired.ghidramcp.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import com.lauriewired.ghidramcp.core.GhidraAnalysisService.WriteExecutor;

import ghidra.program.model.listing.Program;

/**
 * Undo and redo of program changes. Every MCP write runs in exactly one transaction (named after
 * the tool, e.g. "Rename function"), and Ghidra turns each committed transaction into one undo
 * step: undoing once reverts one MCP write, however many things it touched. Writes that fail are
 * rolled back and leave no step. In the Ghidra GUI the stack is the user's own: it is shared with
 * the Edit menu, so undo can revert what the user did and the user can revert what the MCP did.
 */
public class UndoOperations {

	public static final int MAX_UNDO_COUNT = 50;
	/** Step names listed by undo_status (most recent first). */
	public static final int MAX_LISTED_STEPS = 50;

	/**
	 * State of the undo stack. {@code undoNames} and {@code redoNames} start with the step the next
	 * undo or redo applies to; {@code undoTruncated} / {@code redoTruncated} say more steps exist.
	 */
	public record UndoStatus(boolean canUndo, boolean canRedo, String undoName, String redoName,
			List<String> undoNames, boolean undoTruncated, List<String> redoNames,
			boolean redoTruncated) {
	}

	/** What an undo or redo did: the steps in the order they were applied, and the new state. */
	public record UndoResult(String action, int count, List<String> steps, UndoStatus status) {
	}

	private final WriteExecutor writeExecutor;

	public UndoOperations(WriteExecutor writeExecutor) {
		this.writeExecutor = writeExecutor;
	}

	public UndoStatus status(Program program) {
		List<String> undo = names(program.getAllUndoNames());
		List<String> redo = names(program.getAllRedoNames());
		return new UndoStatus(program.canUndo(), program.canRedo(),
			program.canUndo() ? program.getUndoName() : null,
			program.canRedo() ? program.getRedoName() : null, limit(undo),
			undo.size() > MAX_LISTED_STEPS, limit(redo), redo.size() > MAX_LISTED_STEPS);
	}

	/**
	 * Reverts the last {@code count} steps, all or nothing as far as the count goes: asking for more
	 * steps than the stack holds is refused without changing anything. With {@code expected}, the
	 * next step must have exactly that name (CONFLICT otherwise): a guard against reverting
	 * something else than you think, such as the initial analysis.
	 */
	public UndoResult undo(Program program, int count, String expected) {
		return apply(program, true, count, expected);
	}

	/** Re-applies the last {@code count} undone steps; same rules as {@link #undo}. */
	public UndoResult redo(Program program, int count, String expected) {
		return apply(program, false, count, expected);
	}

	private UndoResult apply(Program program, boolean undo, int count, String expected) {
		String verb = undo ? "undo" : "redo";
		if (count < 1 || count > MAX_UNDO_COUNT) {
			throw McpException.invalidParameter(
				"count must be between 1 and " + MAX_UNDO_COUNT + " (got " + count + ")");
		}
		return writeExecutor.execute(() -> {
			List<String> available = undo ? program.getAllUndoNames() : program.getAllRedoNames();
			if (available.isEmpty()) {
				throw McpException.notFound("Nothing to " + verb);
			}
			if (count > available.size()) {
				throw McpException.invalidParameter("Cannot " + verb + " " + count + " steps: only " +
					available.size() + " available; nothing was changed");
			}
			String next = undo ? program.getUndoName() : program.getRedoName();
			if (expected != null && !expected.isEmpty() && !expected.equals(next)) {
				throw McpException.mismatch("The next step to " + verb + " is '" + next +
					"', not the expected '" + expected + "'; nothing was changed");
			}
			List<String> steps = new ArrayList<>();
			try {
				for (int i = 0; i < count; i++) {
					steps.add(undo ? program.getUndoName() : program.getRedoName());
					if (undo) {
						program.undo();
					}
					else {
						program.redo();
					}
				}
			}
			catch (IOException e) {
				throw McpException.failed(
					"Could not " + verb + " after " + (steps.size() - 1) + " step(s): " +
						e.getMessage(),
					e);
			}
			return new UndoResult(verb, steps.size(), steps, status(program));
		});
	}

	private static List<String> names(List<String> all) {
		return all == null ? List.of() : all;
	}

	private static List<String> limit(List<String> names) {
		return names.size() > MAX_LISTED_STEPS ? new ArrayList<>(names.subList(0, MAX_LISTED_STEPS))
				: new ArrayList<>(names);
	}
}
