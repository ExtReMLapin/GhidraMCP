"""Rules about where Ghidra projects may live."""

from __future__ import annotations

from pathlib import Path


def dotted_element(path: str | Path) -> str | None:
    """The first element of `path` that starts with a dot (".ghidra-mcp"), or None.

    Ghidra refuses to create a project in a directory when any element of its path starts with
    a dot ("Path element starting with '.' is not permitted"), whatever binary is opened. The
    drive or root is not an element, and "." / ".." are not hidden folders.
    """
    p = Path(path)
    parts = p.parts[1:] if p.anchor else p.parts
    for part in parts:
        if part.startswith(".") and part not in (".", ".."):
            return part
    return None


def dotted_message(path: str | Path, what: str = "projects_root") -> str:
    """The sentence that tells the user what is wrong with `path` and what to do."""
    return (
        f"{what} {path} has a folder starting with a dot ({dotted_element(path)}), and Ghidra "
        f"does not allow that in a project path. Use a folder without one, for example "
        f"{Path.home() / 'ghidra-mcp' / 'projects'}"
    )
