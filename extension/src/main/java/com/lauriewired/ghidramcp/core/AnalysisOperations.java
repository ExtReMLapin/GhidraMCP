package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.str;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.lauriewired.ghidramcp.core.GhidraAnalysisService.WriteExecutor;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.AutoAnalysisManagerListener;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TimeoutTaskMonitor;

/** Runs Ghidra's automatic analysis again, on the whole program or on one address range. */
public class AnalysisOperations {

	public static final int DEFAULT_TIMEOUT_SECONDS = 30;
	/** Longer than this would outlast the Python client's read timeout (90 s). */
	public static final int MAX_TIMEOUT_SECONDS = 80;
	public static final int MAX_LOG_LENGTH = 4000;

	/**
	 * Result of reanalyze. In a headless session analysis runs inside the request: {@code completed}
	 * says it ran to the end, {@code timedOut} that the time budget cut it short (what was found
	 * stays; run it again to continue). In the GUI the analysis is only scheduled as a background
	 * task ({@code background} true, counts and log are those from before it ran).
	 */
	public record Reanalyzed(String start, String end, boolean background, boolean completed,
			boolean timedOut, long elapsedMillis, int functionsBefore, int functionsAfter,
			String log, boolean logTruncated) {
	}

	private final Transactions transactions;

	public AnalysisOperations(WriteExecutor writeExecutor) {
		this.transactions = new Transactions(writeExecutor);
	}

	/**
	 * @param start first address of the range to analyze again, or null (with {@code end} null) for
	 *            the whole program
	 * @param end last address (inclusive)
	 * @param background true in the GUI, where analysis runs as a background task of the tool
	 */
	public Reanalyzed reanalyze(Program program, String start, String end, int timeoutSeconds,
			boolean background) {
		boolean hasStart = start != null && !start.isBlank();
		boolean hasEnd = end != null && !end.isBlank();
		if (hasStart != hasEnd) {
			throw McpException.invalidParameter("Give both start and end, or neither");
		}
		if (timeoutSeconds < 1 || timeoutSeconds > MAX_TIMEOUT_SECONDS) {
			throw McpException.invalidParameter("timeout_seconds must be between 1 and " +
				MAX_TIMEOUT_SECONDS + " (got " + timeoutSeconds + ")");
		}
		// An empty set would mean "the whole program" to the analysis manager.
		AddressSet restrict = null;
		if (hasStart) {
			restrict = ToolArgs.scope(program, start, end).intersect(program.getMemory());
			if (restrict.isEmpty()) {
				throw McpException.notFound("The range " + start + ".." + end + " contains no memory");
			}
		}
		AddressSet set = restrict;
		String from = restrict != null ? str(restrict.getMinAddress()) : null;
		String to = restrict != null ? str(restrict.getMaxAddress()) : null;

		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
		if (manager.isAnalyzing()) {
			throw McpException.mismatch("Analysis is already running; try again when it is done");
		}
		int before = GhidraAnalysisService.count(program.getFunctionManager().getFunctions(true));
		long started = System.nanoTime();

		if (background) {
			manager.initializeOptions();
			manager.reAnalyzeAll(set);
			manager.startAnalysis(ghidra.util.task.TaskMonitor.DUMMY);
			return new Reanalyzed(from, to, true, false, false, millisSince(started), before,
				before, null, false);
		}

		TimeoutTaskMonitor monitor = TimeoutTaskMonitor.timeoutIn(timeoutSeconds, TimeUnit.SECONDS);
		AtomicReference<String> log = new AtomicReference<>("");
		AutoAnalysisManagerListener listener =
			(m, cancelled) -> log.set(m.getMessageLog().toString());
		GhidraScriptUtil.acquireBundleHostReference();
		try {
			return transactions.write(program, "Reanalyze", () -> {
				manager.initializeOptions();
				manager.reAnalyzeAll(set);
				manager.addListener(listener);
				manager.startAnalysis(monitor);
				boolean timedOut = monitor.didTimeout();
				if (!timedOut && set == null) {
					GhidraProgramUtilities.markProgramAnalyzed(program);
				}
				String text = log.get();
				boolean truncated = text.length() > MAX_LOG_LENGTH;
				return new Reanalyzed(from, to, false, !timedOut, timedOut, millisSince(started),
					before, GhidraAnalysisService.count(
						program.getFunctionManager().getFunctions(true)),
					truncated ? text.substring(0, MAX_LOG_LENGTH) : text, truncated);
			});
		}
		finally {
			manager.removeListener(listener);
			monitor.finished();
			GhidraScriptUtil.releaseBundleHostReference();
		}
	}

	private static long millisSince(long startNanos) {
		return (System.nanoTime() - startNanos) / 1_000_000L;
	}
}
