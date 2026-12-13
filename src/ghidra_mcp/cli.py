"""Command-line entry point for the ghidra-mcp server."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
from pathlib import Path

from ghidra_mcp.backend import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_GHIDRA_SERVER,
    DEFAULT_READ_TIMEOUT,
    DeferredBackend,
    GhidraBackend,
)
from ghidra_mcp.paths import dotted_element, dotted_message
from ghidra_mcp.server import create_server
from ghidra_mcp.setup import ConfigError, load_cli_config

logger = logging.getLogger("ghidra_mcp")

TRANSPORTS = ["stdio", "streamable-http", "sse"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghidra-mcp",
        description="MCP server for Ghidra",
        epilog="Setup helper: 'ghidra-mcp setup check' lists what headless mode needs and what "
        "would be installed (read-only); 'ghidra-mcp setup install --yes' installs it; "
        "'ghidra-mcp setup status' shows the saved configuration. See 'ghidra-mcp setup -h'.",
    )
    parser.add_argument(
        "--ghidra-server",
        default=DEFAULT_GHIDRA_SERVER,
        help=f"GhidraMCP backend URL in GUI mode (default: {DEFAULT_GHIDRA_SERVER})",
    )
    parser.add_argument(
        "--transport",
        default="stdio",
        choices=TRANSPORTS,
        help="MCP transport (default: stdio). 'sse' is deprecated; use 'streamable-http'.",
    )
    parser.add_argument(
        "--mcp-host",
        default="127.0.0.1",
        help="Bind host for HTTP transports (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--mcp-port", type=int, default=8081, help="Bind port for HTTP transports (default: 8081)"
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=DEFAULT_CONNECT_TIMEOUT,
        help=f"Backend connect timeout in seconds (default: {DEFAULT_CONNECT_TIMEOUT})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_READ_TIMEOUT,
        help=f"Backend read timeout in seconds (default: {DEFAULT_READ_TIMEOUT})",
    )

    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Expose analysis tools only; reject modification tool calls in this MCP server",
    )

    headless = parser.add_argument_group(
        "headless mode", "Run Ghidra in-process via PyGhidra instead of connecting to the GUI"
    )
    headless.add_argument("--headless", action="store_true", help="Enable headless mode")
    headless.add_argument(
        "--binary",
        type=Path,
        help="Binary to import/open at startup (optional: the open_binary tool loads one later)",
    )
    headless.add_argument(
        "--project",
        type=Path,
        help="Ghidra project directory to create/reuse (default: a temporary project)",
    )
    headless.add_argument(
        "--project-name", help="Ghidra project name (default: <binary>_ghidra_mcp)"
    )
    headless.add_argument(
        "--projects-root",
        type=Path,
        help="Directory where open_binary keeps one project per binary "
        "(default: temporary projects, discarded on exit)",
    )
    headless.add_argument(
        "--open-root",
        type=Path,
        action="append",
        default=[],
        metavar="DIR",
        help="Restrict open_binary to files below DIR (repeatable). Without it, open_binary "
        "accepts any readable file; it is only offered when --binary is not given",
    )
    headless.add_argument(
        "--no-analyze", action="store_true", help="Skip auto-analysis of the program"
    )
    save = headless.add_mutually_exclusive_group()
    save.add_argument(
        "--save",
        dest="save",
        action="store_true",
        default=None,
        help="Save changes on exit (default when --project is given)",
    )
    save.add_argument(
        "--discard",
        dest="save",
        action="store_false",
        help="Discard changes on exit (default for temporary projects)",
    )
    headless.add_argument(
        "--ghidra-install-dir",
        type=Path,
        help="Ghidra installation (default: $GHIDRA_INSTALL_DIR, then the config file, then "
        "the last-run install)",
    )
    headless.add_argument(
        "--extension-jar",
        type=Path,
        help="GhidraMCP.jar to use instead of the extension installed in Ghidra (default: "
        "$GHIDRA_MCP_EXTENSION_JAR, then the config file)",
    )
    headless.add_argument(
        "--config",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="JSON file written by 'ghidra-mcp setup install' (default: ~/.ghidra-mcp/config.json, "
        "used when it exists). Its ghidra_install_dir, extension_jar, projects_root and "
        "open_roots are defaults that the options above override; its java_home is set as "
        "JAVA_HOME for this process before the JVM starts. An explicit --config that is missing "
        "or unreadable is an error",
    )
    headless.add_argument("--language", help="Ghidra language ID, e.g. x86:LE:64:default")
    headless.add_argument("--compiler", help="Ghidra compiler spec ID, e.g. gcc")
    headless.add_argument(
        "--ready-timeout",
        type=float,
        default=30.0,
        help="How long a tool call waits for loading/analysis before failing (default: 30)",
    )
    return parser


def apply_config(args: argparse.Namespace) -> None:
    """Fills option defaults from the config file; command-line options and the existing
    environment variables for the install dir and extension jar take precedence. JAVA_HOME from
    the file is set for this process only, before any JVM exists."""
    try:
        config = load_cli_config(args.config)
    except ConfigError as e:
        logger.error("%s", e)
        sys.exit(1)
    if not config:
        return
    if args.ghidra_install_dir is None and config.get("ghidra_install_dir"):
        if not os.environ.get("GHIDRA_INSTALL_DIR"):
            args.ghidra_install_dir = Path(config["ghidra_install_dir"])
    if args.extension_jar is None and config.get("extension_jar"):
        if not os.environ.get("GHIDRA_MCP_EXTENSION_JAR"):
            args.extension_jar = Path(config["extension_jar"])
    if args.projects_root is None and config.get("projects_root"):
        args.projects_root = Path(config["projects_root"])
    if not args.open_root and config.get("open_roots"):
        args.open_root = [Path(root) for root in config["open_roots"]]
    java_home = config.get("java_home")
    if java_home:
        if Path(java_home).is_dir():
            os.environ["JAVA_HOME"] = java_home
        else:
            logger.warning("java_home from the config file does not exist: %s", java_home)


def main(argv: list[str] | None = None) -> None:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "setup":
        from ghidra_mcp.setup import run_setup

        sys.exit(run_setup(argv[1:]))
    parser = build_parser()
    args = parser.parse_args(argv)
    # stdout carries the MCP stdio stream, so logs must go to stderr.
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr, format="%(levelname)s:%(name)s:%(message)s"
    )
    if args.transport == "sse":
        logger.warning("The 'sse' transport is deprecated; use 'streamable-http'.")

    if args.headless or args.config is not None:
        apply_config(args)
    if args.headless:
        run_headless(args)
    else:
        run_gui(args)


def run_gui(args: argparse.Namespace) -> None:
    backend = GhidraBackend(args.ghidra_server, args.connect_timeout, args.timeout)
    health = backend.health()
    if health is None:
        logger.warning(
            "GhidraMCP backend at %s is not reachable yet; tools will fail until Ghidra is "
            "running with the plugin enabled.",
            backend.base_url,
        )
        capabilities = None
    else:
        program = (health.get("program") or {}).get("name", "no program open")
        logger.info(
            "Connected to Ghidra %s (%s mode): %s",
            health.get("ghidra_version"),
            health.get("mode"),
            program,
        )
        capabilities = set(health.get("capabilities", []))
    mcp = create_server(backend, args.mcp_host, args.mcp_port, capabilities, read_only=args.read_only)
    serve(mcp, args)


def run_headless(args: argparse.Namespace) -> None:
    from ghidra_mcp.headless import HeadlessError, HeadlessOptions, HeadlessSession, protect_stdout

    if args.transport == "stdio":
        protect_stdout()

    options = HeadlessOptions(
        binary=args.binary.expanduser().resolve() if args.binary is not None else None,
        project_dir=args.project,
        project_name=args.project_name,
        analyze=not args.no_analyze,
        save=args.save,
        ghidra_install_dir=args.ghidra_install_dir,
        extension_jar=args.extension_jar,
        language=args.language,
        compiler=args.compiler,
    )
    backend = DeferredBackend(args.connect_timeout, args.timeout, args.ready_timeout)
    session = HeadlessSession(options, backend)
    if args.projects_root is not None:
        session.projects_root = args.projects_root.expanduser().resolve()
        if dotted_element(session.projects_root) is not None:
            logger.error("%s (fix it in %s or with --projects-root)",
                         dotted_message(session.projects_root, "the projects folder"),
                         "~/.ghidra-mcp/config.json")
            sys.exit(1)
        session.projects_root.mkdir(parents=True, exist_ok=True)
    session.open_roots = [root.expanduser().resolve() for root in args.open_root]
    for root in session.open_roots:
        if not root.is_dir():
            logger.error("--open-root is not a directory: %s", root)
            sys.exit(1)
    try:
        session.start()
    except HeadlessError as e:
        logger.error("%s", e)
        sys.exit(1)

    mcp = create_server(
        backend,
        args.mcp_host,
        args.mcp_port,
        capabilities=set(),
        read_only=args.read_only,
        headless=session,
    )

    def serve_then_stop() -> None:
        try:
            serve(mcp, args)
        except Exception:
            logger.exception("MCP server failed")
        finally:
            session.request_stop()

    # Ghidra work stays on the main thread (see HeadlessSession); MCP is served alongside it so
    # clients can initialize while the program is still being analyzed.
    threading.Thread(target=serve_then_stop, name="ghidra-mcp-server", daemon=True).start()
    exit_code = 0
    try:
        session.run()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            session.close()
        except Exception:
            logger.exception("Error while closing the Ghidra session")
            exit_code = 1
    # Lingering non-daemon JVM threads can block interpreter shutdown, so exit directly once the
    # program has been saved or released.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):  # the stdio transport may already have closed stdout
            pass
    os._exit(exit_code)


def serve(mcp, args: argparse.Namespace) -> None:
    if args.transport != "stdio":
        path = "/mcp" if args.transport == "streamable-http" else "/sse"
        logger.info("Serving MCP on http://%s:%d%s", args.mcp_host, args.mcp_port, path)
    try:
        mcp.run(transport=args.transport)
    except KeyboardInterrupt:
        pass
