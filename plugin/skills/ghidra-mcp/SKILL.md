---
name: ghidra-mcp
description: Use when the user wants to install, set up, update or repair the Ghidra MCP server ("set up ghidra-mcp", "install ghidra-mcp"), or when the `ghidra` tools are missing, the server shows as failed, or it says Ghidra, the JDK or the extension is not found. Also use before telling the user that Ghidra is unavailable.
---

# Setting up ghidra-mcp

The `ghidra` MCP server runs Ghidra headless: no Ghidra window is needed. It needs three things on the
machine: a Ghidra install, a JDK that Ghidra accepts, and the GhidraMCP extension built for that exact
Ghidra version. The `setup` command finds or fetches all three and writes `~/.ghidra-mcp/config.json`,
which the server reads at start.

Run it with this prefix (call it `GHIDRA_MCP`):

    uvx --python 3.13 --from "ghidra-mcp[headless] @ git+https://github.com/ExtReMLapin/GhidraMCP" ghidra-mcp

## Procedure

1. **Check first. This changes nothing.** Run `GHIDRA_MCP setup check`. It prints a checklist: the
   Ghidra versions found, the JDK each one needs (Ghidra 12.1.4 needs JDK 21, Ghidra 12.2 needs JDK 25;
   the command reads the real minimum from Ghidra, do not guess), free disk space, and the exact list of
   what would be downloaded or written, with URL, size and SHA-256.
2. **Show the user that checklist in plain words and ask before installing.** Say what will be
   downloaded (a full Ghidra is about 540 MB, a JDK about 200 MB, the extension about 150 KB) and where it
   goes. Do not run the install on your own initiative, even if the plan looks harmless. If the user
   wants a specific Ghidra version, add `--ghidra-version X`. If they want to keep their own Ghidra or
   JDK, add `--ghidra-dir DIR` or `--jdk-dir DIR`, and `--no-ghidra-download` to forbid fetching Ghidra.
3. **Only after an explicit yes**, run `GHIDRA_MCP setup install --yes` (with the same options as the
   check). It verifies every download against a checksum published by GitHub or Adoptium and stops at the
   first error. If no checksum is available it refuses to continue: report that, do not work around it.
4. Run `GHIDRA_MCP setup status`, then tell the user to run `/reload-plugins` (or restart Claude Code)
   so the `ghidra` server starts with the new configuration.
5. Check that it works: call `ghidra_status`, then `open_binary` on a file the user names.

## Things to know

- Exit codes of `setup`: 0 done, 1 error, 3 `install` was run without `--yes`, 4 the plan is blocked
  (for example no checksum was found).
- The server only opens files under the folders the user allowed with `--open-root` in
  `~/.ghidra-mcp/config.json` (`open_roots`). If `open_binary` says a path is outside the allowed roots,
  ask the user which folder to add and edit that list; do not widen it on your own.
- The first start of the server downloads Python packages and can take longer than the usual 30 second
  MCP start timeout. If the server shows as failed right after installation, run
  `GHIDRA_MCP --help` once to warm the cache, then `/reload-plugins`.
- The extension must match the Ghidra version exactly. After the user upgrades Ghidra, run `setup check`
  again: it will propose the extension for the new version.
- `--read-only` removes every tool that changes the program. Mention it if the user wants a safe,
  look-but-don't-touch session.
