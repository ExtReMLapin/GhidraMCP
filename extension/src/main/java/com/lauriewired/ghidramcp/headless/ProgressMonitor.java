package com.lauriewired.ghidramcp.headless;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * A task monitor that remembers what the task reports, so another thread can read it while the
 * task runs.
 *
 * <p>Ghidra's {@link TaskMonitorAdapter} ignores messages and progress (its getters return
 * null, {@link TaskMonitor#NO_PROGRESS_VALUE} and 0), so it cannot tell how far an analysis has
 * got. This class keeps the latest message, progress, maximum and indeterminate flag in
 * lock-free fields: the working thread only does a volatile write (or an atomic add) per call
 * and the reading thread never blocks it. The values are read one by one, so a snapshot taken
 * while the task changes analyzer can mix the end of one and the start of the next; callers
 * must treat it as approximate.
 *
 * <p>For an analysis, {@link #trackAnalyzers} gives the names of the enabled analyzers. Ghidra
 * announces each analyzer it runs with {@code setMessage(analyzer.getName())}, so a message equal
 * to one of those names tells which analyzer is running and how many distinct ones have started.
 * The other messages are scanned for an address (analyzers often say where they are: "Setting PRE
 * comments at 140001000", "Decompiling FUN_14000a1b0"); the last one found since the current
 * analyzer started is kept as {@link #getAddress()}.
 *
 * <p>Cancellation is the adapter's: it only works when constructed with {@code cancelEnabled}.
 */
public final class ProgressMonitor extends TaskMonitorAdapter {

	private static final int MIN_ADDRESS_DIGITS = 6;
	private static final int MAX_ADDRESS_DIGITS = 16;

	private volatile String message;
	private final AtomicLong progress = new AtomicLong(NO_PROGRESS_VALUE);
	private volatile long maximum;
	private volatile boolean indeterminate;

	private volatile Set<String> analyzerNames = Set.of();
	private final Set<String> startedAnalyzers = ConcurrentHashMap.newKeySet();
	private volatile String analyzer;
	private volatile String address;

	public ProgressMonitor(boolean cancelEnabled) {
		super(cancelEnabled);
	}

	/** Declares the names of the analyzers that are going to run (call before the analysis). */
	public void trackAnalyzers(String[] names) {
		analyzerNames = Set.of(names);
	}

	/** The analyzer that started last, or null. */
	public String getAnalyzer() {
		return analyzer;
	}

	/** How many distinct tracked analyzers have started (one may start several times). */
	public int getAnalyzersStarted() {
		return startedAnalyzers.size();
	}

	/** How many analyzers {@link #trackAnalyzers} declared. */
	public int getAnalyzersTracked() {
		return analyzerNames.size();
	}

	/**
	 * The last address-like token (hex digits, as in "14002f248" or "FUN_14002f248") found in a
	 * message since the current analyzer started, or null. It is only text: the caller must check
	 * that it is an address of the program.
	 */
	public String getAddress() {
		return address;
	}

	@Override
	public void setMessage(String message) {
		this.message = message;
		if (message == null) {
			return;
		}
		if (analyzerNames.contains(message)) {
			analyzer = message;
			startedAnalyzers.add(message);
			address = null;
			return;
		}
		String found = findAddress(message);
		if (found != null) {
			address = found;
		}
	}

	/**
	 * The first run of 6 to 16 hex digits (with at least one decimal digit, so words such as
	 * "decade" do not count) that is not glued to other letters or digits, ignoring a "0x"
	 * prefix; null if there is none.
	 */
	static String findAddress(String text) {
		int n = text.length();
		int i = 0;
		while (i < n) {
			char c = text.charAt(i);
			if (!isHex(c) || (i > 0 && Character.isLetterOrDigit(text.charAt(i - 1)))) {
				i++;
				continue;
			}
			int start = i;
			if (c == '0' && i + 2 < n && (text.charAt(i + 1) == 'x' || text.charAt(i + 1) == 'X')) {
				start = i + 2;
			}
			int j = start;
			boolean digit = false;
			while (j < n && isHex(text.charAt(j))) {
				digit |= Character.isDigit(text.charAt(j));
				j++;
			}
			int length = j - start;
			boolean bounded = j == n || !Character.isLetterOrDigit(text.charAt(j));
			if (bounded && digit && length >= MIN_ADDRESS_DIGITS && length <= MAX_ADDRESS_DIGITS) {
				return text.substring(start, j);
			}
			i = Math.max(j, i + 1);
		}
		return null;
	}

	private static boolean isHex(char c) {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
	}

	@Override
	public String getMessage() {
		return message;
	}

	@Override
	public void setProgress(long value) {
		progress.set(value);
	}

	@Override
	public void incrementProgress(long incrementAmount) {
		progress.addAndGet(incrementAmount);
	}

	@Override
	public long getProgress() {
		return progress.get();
	}

	@Override
	public void initialize(long max) {
		setMaximum(max);
		setProgress(0);
	}

	@Override
	public void setMaximum(long max) {
		this.maximum = max;
		progress.accumulateAndGet(max, (current, limit) -> current > limit ? limit : current);
	}

	@Override
	public long getMaximum() {
		return maximum;
	}

	@Override
	public void setIndeterminate(boolean indeterminate) {
		this.indeterminate = indeterminate;
	}

	@Override
	public boolean isIndeterminate() {
		return indeterminate;
	}
}
