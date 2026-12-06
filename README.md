[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![GitHub stars](https://img.shields.io/github/stars/ExtReMLapin/GhidraMCP)](https://github.com/ExtReMLapin/GhidraMCP/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/ExtReMLapin/GhidraMCP)](https://github.com/ExtReMLapin/GhidraMCP/network/members)
[![GitHub contributors](https://img.shields.io/github/contributors/ExtReMLapin/GhidraMCP)](https://github.com/ExtReMLapin/GhidraMCP/graphs/contributors)

![ghidra_MCP_logo](https://github.com/user-attachments/assets/4986d702-be3f-4697-acce-aea55cd79ad3)


# ghidraMCP
ghidraMCP is an Model Context Protocol server for allowing LLMs to autonomously reverse engineer applications. It exposes numerous tools from core Ghidra functionality to MCP clients.

> [!TIP]
> ## Quick start (Claude Code)
>
> **1.** Install [uv](https://docs.astral.sh/uv/) if you do not have it, then run this one line in a terminal
> (Claude Code 2.1.275 or later):
>
> ```
> claude plugin install ghidra-mcp --marketplace ExtReMLapin/GhidraMCP
> ```
>
> Or from inside Claude Code: `/plugin marketplace add ExtReMLapin/GhidraMCP`, then
> `/plugin install ghidra-mcp@ghidra-mcp`.
>
> **2.** Start Claude Code (or run `/reload-plugins`) and ask: **`set up ghidra-mcp`**
>
> Claude first runs a read-only check and shows you what is missing: Ghidra, the right JDK (21 for
> Ghidra 12.1.4, 25 for 12.2), and the extension for your Ghidra version. **Nothing is downloaded until
> you say yes.** Every download is checked against a checksum published by GitHub or Adoptium, and the
> install stops at the first error.
>
> Not on Claude Code, or you prefer to do it yourself: see [Installation](#installation). The same
> setup works from a terminal: `uvx --python 3.13 --from "ghidra-mcp[headless] @ git+https://github.com/ExtReMLapin/GhidraMCP" ghidra-mcp setup check`.

> **About this fork.** Fork of [LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP).
> Several useful upstream PRs have been sitting open for months, so this fork merges the ones
> that fit and adds what was missing. Tested on Windows with Ghidra 12.1.4 and 12.2,
> headless. The GUI path is untouched but not tested here.
>
> What changes, and what you get:
>
> - **No Ghidra window needed.** Upstream wants the GUI open, or one binary fixed at startup.
>   Here the server starts alone and the model calls `open_binary(path)` for each file it needs.
>   Analysis is kept per file content, so reopening a file brings your renames back.
>   `--open-root` limits which folders can be opened.
> - **Read-only mode** (`--read-only`, upstream PR #189 by Alican Akyol). Removes every tool
>   that edits the program. Useful for binaries you do not trust.
> - **Types** (upstream PR #191 by manasghandat). Create and edit structs, unions, enums and
>   typedefs, then apply them. Before, the model could read types but not fix them.
> - **Raw bytes.** `search_bytes` (with `??` wildcards), `get_bytes`, `write_bytes`. Made for
>   firmware: find a pattern, patch it, and only write if the bytes are what you expect.
> - **Missed code.** `disassemble_range` lists code outside any function and `create_function`
>   makes one. On raw firmware auto-analysis skips code, and there was no way to say
>   "this is a function".
> - **ARM/Thumb and the rest of the day-to-day work.** `disassemble_at` with a mode, labels,
>   all five comment types (read and write), manual references, function attributes such as
>   `no_return`, a call graph deeper than one level, local variables and jump tables.
> - **One-step setup.** A Claude Code plugin and a `ghidra-mcp setup` command find or fetch
>   Ghidra, the matching JDK and the extension, after asking you.
> - **Emulation, patching and undo.** `emulate_function`, `assemble_at`, `undo`/`redo`, memory blocks,
>   bookmarks, equates, `search_instructions` and `get_pcode`.
> - **Progress while it loads.** `ghidra_status` tells which analyzer runs and how far it is.
> - **MCP metadata.** Every tool has a title and read-only/destructive hints, so a client can
>   ask for confirmation on writes only. Tools with big outputs ask the client to keep more
>   text inline.
>
> The Java extension changed too, so the upstream release zip does not have these tools. Build
> it from this repo (see [Building from Source](#building-from-source)).

https://github.com/user-attachments/assets/36080514-f227-44bd-af84-78e29ee1d7f9


# Features
MCP Server + Ghidra Plugin. 87 tools: 42 only read. The other 45 change the program or the project, and `--read-only` removes them all except `open_binary` (it writes project files, never the program). Two of the read tools, `get_current_address` and `get_current_function`, follow your cursor and only exist when Ghidra runs with its window.

| Area | Tools | What it is for |
|---|---|---|
| Open a file (headless) | `open_binary`, `ghidra_status`, `save_program` | Start with no Ghidra window. Analysis is kept per file content, so renames survive a reopen |
| Read code | `decompile_function`, `decompile_function_by_address`, `disassemble_function`, `disassemble_range`, `get_function_by_address`, `get_current_function`, `get_current_address` | Read a function as C or assembly, or any range, including code outside functions |
| Browse the program | `list_functions`, `list_methods`, `list_classes`, `list_namespaces`, `list_segments`, `list_imports`, `list_exports`, `list_data_items`, `list_strings`, `list_symbols`, `search_functions_by_name`, `get_program_info` | Paged listings and search |
| Follow the code | `get_xrefs_to`, `get_xrefs_from`, `get_function_xrefs`, `get_function_calls`, `get_call_graph`, `get_function_variables`, `list_jump_tables`, `search_instructions`, `get_pcode` | Who calls what, to any depth, real variable names, `switch` targets, a search by mnemonic or constant, and the p-code behind an instruction or a function |
| Raw bytes | `get_bytes`, `read_memory`, `search_bytes` | Read and search with `??` wildcards |
| Missed code (ARM/Thumb) | `disassemble_at`, `create_function`, `set_register_value`, `reanalyze` | Pick ARM or Thumb, turn code the analysis skipped into a function, run the analysis again on a range |
| Run code | `emulate_function` | Emulate a function or a range (x86-64, ARM, Thumb) to decrypt a table or compute a checksum without the hardware. Never writes to the program and never runs anything natively |
| Patch | `assemble_at`, `write_bytes` | Assemble an instruction at an address (dry run by default), or write raw bytes only if they are what you expect |
| Memory map | `create_memory_block`, `set_block_permissions`, `set_image_base`, `list_relocations`, `list_entry_points` | Map RAM, MMIO and ROM of a raw firmware, then see what the loader found |
| Bookmarks and equates | `list_bookmarks`, `set_bookmark`, `delete_bookmark`, `list_equates`, `set_equate`, `clear_equate` | Keep a to-do list in the program, name constants |
| Undo | `undo`, `redo`, `undo_status` | Take back a change. One write is one step. In the Ghidra window the history is shared with you |
| Names and notes | `rename_function`, `rename_function_by_address`, `rename_data`, `rename_variable`, `create_label`, `delete_label`, `get_comments`, `set_comment`, `set_decompiler_comment`, `set_disassembly_comment` | Name things and keep notes, all five comment types readable |
| Functions | `set_function_prototype`, `set_local_variable_type`, `set_function_attributes`, `add_reference`, `remove_reference` | Fix signatures, mark `no_return`, add the jump the analysis missed |
| Data types | `list_data_types`, `get_data_type`, `list_data_type_categories`, `create_struct`, `create_union`, `create_enum`, `create_typedef`, `create_function_definition`, `define_c_types`, `add_struct_field`, `update_struct_field`, `delete_struct_field`, `set_enum_value`, `delete_enum_value`, `rename_data_type`, `delete_data_type`, `apply_data_type` | Define structs, enums and typedefs (from C text or field by field), then apply them |

Every tool has a title, read-only / destructive hints (so a client can ask for confirmation on writes only) and a declared output schema, checked against real answers in the tests.

While a file loads, `ghidra_status` and `open_binary` report progress: the step out of four (open the project, import, analyze, save), the analyzer that is running with its own count (for example 11 of 532), how many analyzers have started out of those enabled, and the address it is working on when it says one. Ghidra does not know in advance how many passes it will make, so there is no single percentage. A client that asks for progress notifications gets them every second.

# Installation

## Prerequisites
- Install [Ghidra](https://ghidra-sre.org) 12.1.4 or 12.2. The extension has to be built for the Ghidra version you run: each release ships one zip per version
- Install [uv](https://docs.astral.sh/uv/) (or Python 3.10+ with `pip install git+https://github.com/ExtReMLapin/GhidraMCP`, then use `ghidra-mcp` as the command below)

## Ghidra
Download the zip that matches your Ghidra version from the [releases](https://github.com/ExtReMLapin/GhidraMCP/releases) of this fork, or build it yourself (see [Building from Source](#building-from-source)). Then import the plugin into Ghidra.

1. Run Ghidra
2. Select `File` -> `Install Extensions`
3. Click the `+` button
4. Select the `ghidra_<version>_PUBLIC_<date>_GhidraMCP.zip` that matches your Ghidra
5. Restart Ghidra
6. Make sure the GhidraMCPPlugin is enabled in `File` -> `Configure` -> `Developer`
7. *Optional*: Configure the port in Ghidra with `Edit` -> `Tool Options` -> `GhidraMCP HTTP Server`

Video Installation Guide:


https://github.com/user-attachments/assets/75f0c176-6da1-48dc-ad96-c182eb4648c3



## MCP Clients

Theoretically, any MCP client should work with ghidraMCP. Most clients accept a JSON config like the following:

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/ExtReMLapin/GhidraMCP",
        "ghidra-mcp",
        "--ghidra-server",
        "http://127.0.0.1:8080/"
      ]
    }
  }
}
```

The server IP and port are configurable and should be set to point to the target Ghidra instance. If not set, both will default to localhost:8080.

For clients that connect to a URL instead of launching a command, first run the MCP server yourself:

```
uvx --from git+https://github.com/ExtReMLapin/GhidraMCP ghidra-mcp --transport streamable-http --mcp-host 127.0.0.1 --mcp-port 8081 --ghidra-server http://127.0.0.1:8080/
```

Then add `http://127.0.0.1:8081/mcp` as a remote server in your client.

## Example 1: VS Code
Run `MCP: Add Server` from the Command Palette, or add the following to `.vscode/mcp.json` in your workspace:

```json
{
  "servers": {
    "ghidra": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/ExtReMLapin/GhidraMCP",
        "ghidra-mcp",
        "--ghidra-server",
        "http://127.0.0.1:8080/"
      ]
    }
  }
}
```

## Example 2: Claude Code
Run the following command:

```
claude mcp add ghidra -- uvx --from git+https://github.com/ExtReMLapin/GhidraMCP ghidra-mcp --ghidra-server http://127.0.0.1:8080/
```

## Headless (no Ghidra GUI)
`ghidra-mcp` can also import and analyze a binary itself using [PyGhidra](https://pypi.org/project/pyghidra/), with no Ghidra GUI running. This needs Python 3.10–3.13, the GhidraMCP extension installed in Ghidra (or `--extension-jar /path/to/GhidraMCP.jar`), and `GHIDRA_INSTALL_DIR` set to your Ghidra 12.1.4 directory:

```
uvx --python 3.13 --from "ghidra-mcp[headless] @ git+https://github.com/ExtReMLapin/GhidraMCP" ghidra-mcp --headless --binary /path/to/target
```

Use the same command and arguments in any of the client configs above. Add `--project DIR` to keep the Ghidra project (and save changes) between runs. On macOS, build Ghidra's decompiler once with `support/gradle/gradlew buildNatives` from the Ghidra directory.

## Byte tools

Three tools work on raw program bytes (hex strings such as `48 8b 05`, addresses as hex strings):

- `search_bytes(pattern, start, end, offset, limit)`: find a byte pattern in initialized memory.
  `??` matches any byte, e.g. `48 8B ?? 10` (1 to 256 bytes, at least one exact byte). Returns a
  page of addresses with the bytes found and the containing function. The search walks at most
  10000 matches; `truncated` says when it stopped there.
- `get_bytes(address, length)`: up to 4096 bytes as compact hex, like `read_memory` without the
  ASCII column (unmapped or uninitialized bytes are reported in `gaps`).
- `write_bytes(address, bytes, expected)`: patch the program database (1 to 1024 bytes) inside one
  Ghidra transaction. Only initialized, non-overlay blocks are writable and a write cannot cross
  the end of its block. If `expected` is given, the write is refused with `CONFLICT` unless the
  current bytes match. The result holds `old_bytes` and `new_bytes`, so a patch can be undone with
  `write_bytes(address, old_bytes, expected=new_bytes)`. Instructions overlapping the patch are
  cleared and disassembled again from their former start addresses (`redisassembled` tells
  whether that worked); defined data, labels and function bodies are not touched.

`write_bytes` is a modification tool: it is not offered with `--read-only`.

## Read-only MCP sessions

Add `--read-only` to any server command above to expose only analysis tools,
in GUI or headless mode. For example:

```sh
uvx --from git+https://github.com/ExtReMLapin/GhidraMCP ghidra-mcp --read-only --ghidra-server http://127.0.0.1:8080/
```

The rename/type/prototype/comment tools and `write_bytes` are omitted from `tools/list`.
Calls to their names are rejected as unknown tools before reaching the backend,
even if a client cached a writable tool list. The default remains writable.

This restricts tool calls through this MCP server, not the Ghidra GUI or direct
access to the Java backend. It does not mount the binary/project read-only,
prevent auto-analysis or project saves, or make model analysis immune to prompt
injection. Decompiled code, strings and symbol names remain untrusted evidence;
read-only mode leaves that evidence intact.

## Code the automatic analysis missed

On raw firmware, auto-analysis often leaves code undiscovered. Two tools cover that:

- `disassemble_range(start, end | length)` lists what exists in an address range (at most
  64 KiB), inside a function or not: `instruction` and `data` lines as they are, and `undefined`
  lines (up to 16 bytes each, with the hex bytes) for bytes that are neither. Paginated with
  `offset`/`limit`; it never changes the program. `disassemble_function` stays the tool for a
  function that already exists.
- `create_function(address, name=None, disassemble=True)` disassembles from the address when
  there is no instruction yet, creates the function (body deduced from the control flow),
  optionally names it, and returns it with `instructions_created`. It fails with `NAME_CONFLICT`
  if a function already contains the address and `DISASSEMBLY_FAILED` if the bytes are not valid
  code or the memory is not executable. It does not re-run auto-analysis. It is a modification
  tool, so `--read-only` hides it; `disassemble_range` stays available.

## Headless without a fixed binary

In headless mode `--binary` is optional. Without it the server starts empty and the
model opens files on demand with `open_binary(path)` (then `ghidra_status`, `save_program`):

```sh
uvx --from git+https://github.com/ExtReMLapin/GhidraMCP "ghidra-mcp[headless]" ghidra-mcp --headless     --projects-root ~/ghidra/projects --open-root ~/firmware
```

- `--projects-root DIR` keeps one Ghidra project per binary, keyed by the file's **content**
  (a firmware patched in place is analyzed afresh; an unchanged file that moved keeps its
  analysis and your renames/comments). Without it, projects are temporary.
- `--open-root DIR` (repeatable) restricts `open_binary` to files below DIR. Without it any
  readable file can be opened, so set it whenever the model reads untrusted material.
- With `--binary`, the server keeps the upstream behavior: one pinned program, no `open_binary`.
- With `--read-only`, `save_program` is not offered; `open_binary` stays available.
- Opening another binary saves the current one, except when its analysis was interrupted.

# Building from Source
1. Set `GHIDRA_INSTALL_DIR` to your Ghidra directory (12.1.4 or 12.2). The zip is built for that version
2. Build the extension with Gradle (Java 21) by running:

`cd extension && $GHIDRA_INSTALL_DIR/support/gradle/gradlew buildExtension`

The generated zip file in `extension/dist/` includes the built Ghidra plugin and its resources. These files are required for Ghidra to recognize the new extension.

- lib/GhidraMCP.jar
- extension.properties
- Module.manifest

The Python MCP server can be run from a checkout with `uv run ghidra-mcp`, and tested with `uv run pytest`.
