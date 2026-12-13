"""Headless mode: load a binary with PyGhidra and serve it through the same Java backend."""

from __future__ import annotations

import logging
import concurrent.futures
import hashlib
import os
import queue
import shutil
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from ghidra_mcp.backend import DeferredBackend
from ghidra_mcp.paths import dotted_element, dotted_message

logger = logging.getLogger("ghidra_mcp.headless")

RESTRICTED_EXTENSIONS_PROPERTY = "ghidra.extensions.classpath.restricted"

NO_PROGRAM_MESSAGE = "No binary is open yet. Call open_binary(path) first."

# The fixed steps of loading a binary, in order. `status` is one of them while that step runs.
# A step that does not apply (the file is already in the project, already analyzed, nothing to
# save, analyze=False) is skipped, so the rank of a step never changes.
LOAD_STEPS = ("opening project", "importing", "analyzing", "saving")

PROGRESS_MONITOR_CLASS = "com.lauriewired.ghidramcp.headless.ProgressMonitor"


class PropertyHookNoiseFilter(logging.Filter):
    """Drops one known, harmless error of PyGhidra's `pyghidra.properties` logger, nothing else.

    With JPype 1.8 (what `uvx` resolves; uv.lock pins 1.5.2, and 1.7.1 is clean too) PyGhidra's
    hook that adds property shortcuts to Java classes (`__jclass_init__`) runs for about 60
    core classes (java.lang.Object, String, Class...) before the class's `class_` slot exists, and
    logs "Failed to add property customizations for <java class ...>" with a traceback ending in
    `AttributeError: Java slot is null`. Measured with PyGhidra 3.2.0 and JPype 1.5.2, 1.7.1 and
    1.8.1: the classes behave the same afterwards (the same properties work), so only the log is
    lost. A record is dropped only if it comes from that logger, has that message and carries
    that exception; any other error from the logger is still shown."""

    LOGGER = "pyghidra.properties"
    MESSAGE = "Failed to add property customizations for"
    ERROR = "Java slot is null"

    def __init__(self) -> None:
        super().__init__()
        self.dropped = 0

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name != self.LOGGER or not str(record.msg).startswith(self.MESSAGE):
            return True
        exc = record.exc_info[1] if record.exc_info else None
        if isinstance(exc, AttributeError) and self.ERROR in str(exc):
            self.dropped += 1
            return False
        return True


def silence_pyghidra_property_noise() -> PropertyHookNoiseFilter:
    """Installs PropertyHookNoiseFilter on the `pyghidra.properties` logger (once). Must be done
    before the JVM starts: that is when the hook runs."""
    logger_ = logging.getLogger(PropertyHookNoiseFilter.LOGGER)
    for existing in logger_.filters:
        if isinstance(existing, PropertyHookNoiseFilter):
            return existing
    noise = PropertyHookNoiseFilter()
    logger_.addFilter(noise)
    return noise


def read_monitor(monitor, resolve_address=None) -> dict:
    """Reads what a Ghidra TaskMonitor reports, without blocking the thread that uses it.

    Returns message, current, maximum and percent; each is None when the monitor does not know:
    no message, no progress set yet (Ghidra's -1), no maximum (0), or an indeterminate task
    (then percent is None whatever the numbers are). The monitor's fields are read one by one
    while the task keeps changing them, so the values can be a little out of step (for instance
    current above maximum right after an analyzer starts: percent is capped at 100).

    A ProgressMonitor (see ProgressMonitor.java) also tells the analyzer that is running, how many
    distinct analyzers have started out of how many are enabled, and the last address text its
    messages mentioned; `resolve_address` turns that text into an address of the program, or
    None if it is not one. Those are None for any other monitor."""
    unknown = {
        "message": None, "current": None, "maximum": None, "percent": None,
        "analyzer": None, "analyzers_started": None, "analyzers_enabled": None, "address": None,
    }
    if monitor is None:
        return unknown
    try:
        message = monitor.getMessage()
        current = int(monitor.getProgress())
        maximum = int(monitor.getMaximum())
        indeterminate = bool(monitor.isIndeterminate())
    except Exception:  # noqa: BLE001 - e.g. the JVM is shutting down; progress is best effort
        return unknown
    message = str(message).strip() if message is not None else ""
    current_value = current if current >= 0 else None
    maximum_value = maximum if maximum > 0 else None
    percent = None
    if current_value is not None and maximum_value is not None and not indeterminate:
        percent = round(100.0 * min(current_value, maximum_value) / maximum_value, 1)
    result = {
        **unknown,
        "message": message or None,
        "current": current_value,
        "maximum": maximum_value,
        "percent": percent,
    }
    try:
        if hasattr(monitor, "getAnalyzer"):
            tracked = int(monitor.getAnalyzersTracked())
            if tracked:
                analyzer = monitor.getAnalyzer()
                result["analyzer"] = str(analyzer) if analyzer is not None else None
                result["analyzers_started"] = int(monitor.getAnalyzersStarted())
                result["analyzers_enabled"] = tracked
            text = monitor.getAddress()
            if text is not None and resolve_address is not None:
                result["address"] = resolve_address(str(text))
    except Exception:  # noqa: BLE001 - best effort, as above
        pass
    return result


def progress_info(status: str, monitor=None, resolve_address=None) -> dict:
    """The `progress` object of ghidra_status.

    `phase` is the status. `step` and `steps` locate it in LOAD_STEPS (step is 0 when nothing is
    loading: "no program", "queued", "failed"; it is `steps` once "ready"). The rest comes from
    `monitor`, the progress of what Ghidra is doing inside the current step (see read_monitor),
    and is all None when the step has no monitor."""
    if status in LOAD_STEPS:
        step = LOAD_STEPS.index(status) + 1
    elif status == "ready":
        step = len(LOAD_STEPS)
    else:
        step = 0
    inner = read_monitor(monitor if status in LOAD_STEPS else None, resolve_address)
    return {"phase": status, "step": step, "steps": len(LOAD_STEPS), **inner}


class HeadlessError(RuntimeError):
    pass


def file_digest(path: Path, length: int = 12) -> str:
    """Short SHA-256 of a file's content, used to key its persistent project."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()[:length]


@dataclass
class HeadlessOptions:
    binary: Path | None
    project_dir: Path | None = None
    project_name: str | None = None
    analyze: bool = True
    save: bool | None = None  # None: save if the project is user-provided
    ghidra_install_dir: Path | None = None
    extension_jar: Path | None = None
    language: str | None = None
    compiler: str | None = None


def protect_stdout() -> None:
    """Points file descriptor 1 at stderr so JVM/Ghidra output can't corrupt the MCP stdio stream,
    and gives Python's sys.stdout a private duplicate of the original stdout."""
    sys.stdout.flush()
    mcp_stdout = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = os.fdopen(mcp_stdout, "w", encoding="utf-8", buffering=1)


class HeadlessSession:
    """Owns the JVM-side state for one headless program: project, program, backend server.

    Ghidra's project APIs hang when first used from a Python thread other than the one that
    started the JVM, so start(), run() and close() must all be called on the main thread. The MCP
    server runs on another thread and calls request_stop() when it exits.
    """

    def __init__(self, options: HeadlessOptions, backend: DeferredBackend):
        self.options = options
        self.backend = backend
        # Where open_binary() creates per-binary projects (None: temporary projects).
        self.projects_root: Path | None = None
        # open_binary() is only offered when no binary is pinned with --binary.
        self.dynamic = options.binary is None
        # When not empty, open_binary() only accepts files below one of these directories.
        self.open_roots: list[Path] = []
        self._temp_dir: Path | None = None
        self._project = None
        self._project_dir: Path | None = None
        self._program = None
        self._consumer = None
        self._server = None
        self._monitor = None  # the analysis monitor: the only one request_open()/request_stop() cancel
        # What describe() reports as the progress inside the current step: the monitor of the
        # step named by _progress_phase (read from other threads; replaced as a pair, see
        # _begin_step).
        self._progress_monitor = None
        self._progress_phase: str | None = None
        self._closing = threading.Event()
        self._jobs: queue.Queue = queue.Queue()
        self._lock = threading.Lock()
        # Set when a load was abandoned: the half-analyzed program must not be saved.
        self._discard_changes = False
        self._generation = 0  # bumped by every open request
        self._load_generation = 0  # generation of the program being loaded/served

    # ---- lifecycle -------------------------------------------------------------------------

    def start(self) -> None:
        """Validates options and starts the JVM."""
        binary = self.options.binary
        if binary is not None and not binary.is_file():
            raise HeadlessError(f"Binary not found: {binary}")
        self._start_jvm()

    def load(self) -> None:
        """Imports (if needed), analyzes and serves the program. Raises on failure."""
        self._open_program()
        self._serve()

    def run(self) -> None:
        """Loads the initial program (if any), then runs jobs posted from other threads (opening
        another binary, saving) until request_stop(). Load failures are reported to tool calls
        instead of raised."""
        if self.options.binary is not None:
            self._load_reporting_errors()
        else:
            self.backend.set_failed(NO_PROGRAM_MESSAGE, status="no program")
        while not self._closing.is_set():
            try:
                job = self._jobs.get(timeout=0.5)
            except queue.Empty:
                continue
            job()

    def request_stop(self) -> None:
        """Thread-safe: interrupts analysis and makes run() return."""
        self._closing.set()
        monitor = self._monitor
        if monitor is not None:
            monitor.cancel()

    def close(self) -> None:
        self._closing.set()
        self._release_current()

    # ---- thread-safe API used by MCP tools ---------------------------------------------------

    def options_for(
        self,
        binary: Path,
        analyze: bool = True,
        language: str | None = None,
        compiler: str | None = None,
    ) -> HeadlessOptions:
        """Options for opening `binary` in its own project under projects_root.

        The project is keyed by the file's content, so a modified file at the same path is
        analyzed afresh instead of reusing a stale analysis (and an unchanged file that was
        moved keeps its analysis)."""
        return HeadlessOptions(
            binary=binary,
            project_dir=self.projects_root,
            project_name=f"{binary.stem}_{file_digest(binary)}",
            analyze=analyze,
            save=self.options.save,
            ghidra_install_dir=self.options.ghidra_install_dir,
            extension_jar=self.options.extension_jar,
            language=language,
            compiler=compiler,
        )

    def request_open(self, options: HeadlessOptions) -> None:
        """Thread-safe: closes the current program (saving it if its project is persistent) and
        opens `options.binary` instead. Progress is visible through the backend's status."""
        with self._lock:
            self._generation += 1
            generation = self._generation
            self.backend.reset("queued")
            monitor = self._monitor
            if monitor is not None:
                monitor.cancel()  # abandon the analysis of the program being replaced
        self._jobs.put(lambda: self._switch(options, generation))

    def call_on_main(self, fn) -> concurrent.futures.Future:
        """Thread-safe: runs fn() on the Ghidra thread once queued jobs are done."""
        future: concurrent.futures.Future = concurrent.futures.Future()

        def job() -> None:
            if not future.set_running_or_notify_cancel():
                return
            try:
                future.set_result(fn())
            except BaseException as e:  # noqa: BLE001 - handed to the caller
                future.set_exception(e)

        self._jobs.put(job)
        return future

    def save_program(self) -> dict:
        """Saves the current program to its project. Must run on the Ghidra thread."""
        if self._program is None:
            raise HeadlessError(NO_PROGRAM_MESSAGE)
        if self._temp_dir is not None:
            raise HeadlessError("The program lives in a temporary project; nothing is kept")
        changed = bool(self._program.isChanged())
        if changed:
            self._program.save("ghidra-mcp save_program", self._task_monitor())
        return {"program": str(self._program.getName()), "saved": changed}

    def progress(self) -> dict:
        """Thread-safe: where the current load is (see progress_info). Never blocks the thread
        that loads: it only reads the monitor's latest values."""
        status = self.backend.status
        monitor = self._progress_monitor if self._progress_phase == status else None
        return progress_info(status, monitor, self._resolve_address)

    def _resolve_address(self, text: str) -> str | None:
        """`text` as an address of the open program (in its memory), in the form the other tools
        print, or None. Used to turn what an analyzer's message mentions into a cursor."""
        program = self._program
        if program is None:
            return None
        try:
            address = program.getAddressFactory().getAddress(text)
            if address is not None and program.getMemory().contains(address):
                return str(address)
        except Exception:  # noqa: BLE001 - not an address of this program
            pass
        return None

    def describe(self) -> dict:
        opts = self.options
        return {
            "binary": str(opts.binary) if opts.binary is not None else None,
            "status": self.backend.status,
            "error": self.backend.failure if self.backend.status == "failed" else None,
            "project_dir": str(self._project_dir) if self._project_dir is not None else None,
            "project_name": opts.project_name,
            "temporary_project": self._temp_dir is not None,
            "progress": self.progress(),
        }

    # ---- loading on the Ghidra thread --------------------------------------------------------

    def _superseded(self) -> bool:
        return self._load_generation != self._generation or self._closing.is_set()

    def _switch(self, options: HeadlessOptions, generation: int) -> None:
        if generation != self._generation:
            return  # a newer open request is already queued
        try:
            self._release_current()
        except Exception:
            logger.exception("Error while closing the previous program")
        self.options = options
        self._load_generation = generation
        self._load_reporting_errors()

    def _load_reporting_errors(self) -> None:
        try:
            self.load()
        except Exception as e:
            if self._superseded():
                logger.info("Loading %s was abandoned", self.options.binary)
                self._discard_changes = True
                return
            logger.exception("Loading %s failed", self.options.binary)
            self.backend.set_failed(f"{e.__class__.__name__}: {e}")

    def _release_current(self) -> None:
        try:
            if self._server is not None:
                self._server.stop()
            if self._program is not None:
                if self._should_save() and not self._discard_changes and self._program.isChanged():
                    logger.info("Saving %s", self._program.getName())
                    self._program.save("ghidra-mcp headless session", self._task_monitor())
                elif self._program.isChanged():
                    logger.info("Discarding unsaved changes to %s", self._program.getName())
                self._program.release(self._consumer)
            if self._project is not None:
                self._project.close()
        finally:
            self._server = self._program = self._consumer = self._project = None
            self._progress_phase = self._progress_monitor = None
            self._project_dir = None
            self._discard_changes = False
            if self._temp_dir is not None:
                shutil.rmtree(self._temp_dir, ignore_errors=True)
                self._temp_dir = None

    # ---- internals -------------------------------------------------------------------------

    def _should_save(self) -> bool:
        if self.options.save is not None:
            return self.options.save
        return self.options.project_dir is not None

    def _start_jvm(self) -> None:
        try:
            from pyghidra.launcher import HeadlessPyGhidraLauncher
        except ImportError as e:
            raise HeadlessError(
                "Headless mode needs PyGhidra. Install with: pip install 'ghidra-mcp[headless]' "
                "(or uvx --from 'ghidra-mcp[headless]' ...)"
            ) from e

        noise = silence_pyghidra_property_noise()
        launcher = HeadlessPyGhidraLauncher(install_dir=self.options.ghidra_install_dir)
        jar = self._explicit_extension_jar()
        if jar is not None:
            # Installed extensions are otherwise on the system classpath ahead of class files
            # added after startup, so an installed GhidraMCP would shadow the requested jar.
            launcher.add_vmargs(f"-D{RESTRICTED_EXTENSIONS_PROPERTY}=true")
            launcher.add_class_files(str(jar))
        logger.info("Starting Ghidra from %s", launcher.install_dir)
        launcher.start()
        if noise.dropped:
            logger.debug("Ignored %d known PyGhidra/JPype property-hook errors", noise.dropped)

        import jpype

        try:
            backend_class = jpype.JClass("com.lauriewired.ghidramcp.headless.HeadlessBackend")
        except TypeError as e:
            raise HeadlessError(
                "The GhidraMCP extension classes were not found. Install the GhidraMCP extension "
                "in Ghidra or pass --extension-jar /path/to/GhidraMCP.jar"
            ) from e

        loaded = self._class_location(backend_class)
        logger.info("Using GhidraMCP classes from %s", loaded or "<unknown>")
        if jar is not None and loaded is not None and loaded != jar:
            raise HeadlessError(f"Requested extension jar {jar} but Ghidra loaded {loaded}")

    def _explicit_extension_jar(self) -> Path | None:
        """The jar requested via option or environment, or None to use the installed extension."""
        explicit = self.options.extension_jar or os.environ.get("GHIDRA_MCP_EXTENSION_JAR")
        if not explicit:
            return None
        jar = Path(explicit).expanduser().resolve()
        if not jar.is_file():
            raise HeadlessError(f"Extension jar not found: {jar}")
        return jar

    @staticmethod
    def _class_location(java_class) -> Path | None:
        try:
            from java.io import File

            url = java_class.class_.getProtectionDomain().getCodeSource().getLocation()
            return Path(str(File(url.toURI()).getCanonicalPath()))
        except Exception:  # noqa: BLE001 - diagnostics only
            return None

    def _task_monitor(self):
        from ghidra.util.task import TaskMonitor

        return TaskMonitor.DUMMY

    def _open_project(self):
        import pyghidra

        opts = self.options
        if opts.project_dir is not None:
            project_dir = opts.project_dir.expanduser().resolve()
            project_dir.mkdir(parents=True, exist_ok=True)
        else:
            self._temp_dir = Path(tempfile.mkdtemp(prefix="ghidra-mcp-"))
            project_dir = self._temp_dir
        self._project_dir = project_dir
        name = opts.project_name or f"{opts.binary.stem}_ghidra_mcp"
        if dotted_element(project_dir) is not None:
            raise HeadlessError(dotted_message(project_dir, "The projects folder"))
        try:
            return pyghidra.open_project(str(project_dir), name, create=True)
        except Exception as e:
            if "starting with '.'" in str(e):
                raise HeadlessError(dotted_message(project_dir, "The projects folder")) from e
            if "lock" in str(e).lower() or "LockException" in type(e).__name__:
                raise HeadlessError(
                    f"Project '{name}' in {project_dir} is locked; close it in the Ghidra GUI "
                    f"(or any other headless session) first"
                ) from e
            raise

    def _new_monitor(self, cancellable: bool):
        """A monitor that remembers what the task reports (see ProgressMonitor.java). With an
        extension jar that predates it, falls back to Ghidra's plain adapter, which ignores
        progress: the steps are then reported without anything inside them."""
        import jpype

        try:
            return jpype.JClass(PROGRESS_MONITOR_CLASS)(cancellable)
        except Exception:  # noqa: BLE001 - class missing from an older GhidraMCP jar
            logger.warning("%s not found; progress inside a step is unavailable", PROGRESS_MONITOR_CLASS)
            from ghidra.util.task import TaskMonitorAdapter

            return TaskMonitorAdapter(cancellable)

    def _begin_step(self, step: str, monitored: bool = False, cancellable: bool = False):
        """Makes `step` (one of LOAD_STEPS) the current status; returns the monitor that reports
        its progress to describe(), or None when `monitored` is false."""
        monitor = self._new_monitor(cancellable) if monitored else None
        self._progress_phase = None  # a reader must not pair the new status with the old monitor
        self._progress_monitor = monitor
        self._progress_phase = step
        self.backend.status = step
        return monitor

    def _track_analyzers(self, monitor) -> None:
        """Tells a ProgressMonitor which analyzers are enabled for the program, so that it can
        report "analyzer 7 of 24". The analyzers are the boolean options of the program's analysis
        options that name an analyzer of the program's analysis manager; their value says whether
        they run. Not every enabled analyzer necessarily runs (one with nothing to do is never
        started) and one may run several times. Does nothing for a plain monitor."""
        if not hasattr(monitor, "trackAnalyzers"):
            return
        try:
            import jpype
            from ghidra.app.plugin.core.analysis import AutoAnalysisManager
            from ghidra.program.model.listing import Program

            manager = AutoAnalysisManager.getAnalysisManager(self._program)
            options = self._program.getOptions(Program.ANALYSIS_PROPERTIES)
            names = [
                str(name)
                for name in options.getOptionNames()
                if manager.getAnalyzer(name) is not None and options.getBoolean(name, False)
            ]
            monitor.trackAnalyzers(jpype.JArray(jpype.JString)(names))
        except Exception:  # noqa: BLE001 - only the "analyzer n of m" figures are lost
            logger.warning("Could not list the enabled analyzers", exc_info=True)

    def _open_program(self) -> None:
        import pyghidra
        from ghidra.program.util import GhidraProgramUtilities

        opts = self.options
        self._begin_step("opening project")
        self._project = self._open_project()
        program_path = "/" + opts.binary.name
        imported = False
        if self._project.getProjectData().getFile(program_path) is None:
            # Not cancellable: abandoning an import was never possible, and a half-finished one
            # must not reach the project.
            monitor = self._begin_step("importing", monitored=True)
            logger.info("Importing %s", opts.binary)
            loader = pyghidra.program_loader().project(self._project).source(str(opts.binary))
            loader = loader.name(opts.binary.name).monitor(monitor)
            if opts.language:
                loader = loader.language(opts.language)
            if opts.compiler:
                loader = loader.compiler(opts.compiler)
            results = loader.load()
            try:
                program_path = results.getPrimary().save(monitor).getPathname()
            finally:
                results.close()
            imported = True
        else:
            logger.info("Opening existing program %s from the project", program_path)

        self._program, self._consumer = pyghidra.consume_program(self._project, program_path)

        if opts.analyze and (imported or not GhidraProgramUtilities.isAnalyzed(self._program)):
            self._monitor = self._begin_step("analyzing", monitored=True, cancellable=True)
            self._track_analyzers(self._monitor)
            logger.info("Analyzing %s (this can take a while)", self._program.getName())
            try:
                pyghidra.analyze(self._program, self._monitor)
            finally:
                self._monitor = None
            # pyghidra.analyze cancels its monitor on completion, so check our own flags.
            if self._superseded():
                raise HeadlessError("Analysis was interrupted")
            if self._should_save() and self._program.isChanged():
                # Keep the analysis even if the MCP client kills this process later.
                monitor = self._begin_step("saving", monitored=True)
                logger.info("Saving the analysis of %s", self._program.getName())
                self._program.save("ghidra-mcp analysis", monitor)

    def _serve(self) -> None:
        import jpype

        backend_cls = jpype.JClass("com.lauriewired.ghidramcp.headless.HeadlessBackend")
        self._server = backend_cls.start(self._program, 0)
        url = f"http://127.0.0.1:{self._server.getPort()}/"
        logger.info("Serving %s on %s", self._program.getName(), url)
        with self._lock:
            if self._load_generation == self._generation:
                self._progress_phase = self._progress_monitor = None
                self.backend.set_ready(url)
