"""Ghidra refuses a project path with a folder starting with a dot ("Path element starting with
'.' is not permitted"), so ~/.ghidra-mcp/projects, the old default, made open_binary fail on every
file (issue #1). The default moved, and a path with a dot is refused early with a clear message."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ghidra_mcp import headless as headless_module
from ghidra_mcp import setup as gsetup
from ghidra_mcp.backend import DeferredBackend
from ghidra_mcp.headless import HeadlessError, HeadlessOptions, HeadlessSession
from ghidra_mcp.paths import dotted_element, dotted_message

from test_setup import make_ghidra, make_jdk, world, headless_run, write_config  # noqa: F401


def test_dotted_element_finds_the_first_folder_starting_with_a_dot():
    assert dotted_element(Path("C:/Users/me/.ghidra-mcp/projects")) == ".ghidra-mcp"
    assert dotted_element(Path("/home/me/.local/share/p")) == ".local"
    assert dotted_element(Path("/home/me/ghidra/projects")) is None
    assert dotted_element(Path("C:/Users/me/ghidra-mcp/projects")) is None


def test_dot_and_dotdot_are_not_hidden_folders_and_a_dot_inside_a_name_is_fine():
    assert dotted_element(Path("a/./b/../c")) is None
    assert dotted_element(Path("/srv/ghidra.v2/projects.d")) is None


def test_message_names_the_folder_and_suggests_another_path():
    text = dotted_message(Path("/home/me/.ghidra-mcp/projects"))
    assert ".ghidra-mcp" in text and "projects_root" in text and "ghidra-mcp" in text


def test_default_projects_root_has_no_dot(world):  # noqa: F811
    world.publish()
    make_ghidra(world.home / "ghidra", "12.1.4")
    make_jdk(world.home / "ghidra" / "jdk-21.0.12.1+1", "21.0.12.1")
    world.ctx.jdk_parents.append(world.home / "ghidra")
    assert world.run("install", "--yes", "--ghidra-version", "12.1.4") == gsetup.EXIT_OK
    config = json.loads((world.data / "config.json").read_text())
    root = Path(config["projects_root"])
    assert root == world.home / "ghidra-mcp" / "projects"
    assert dotted_element(root) is None and root.is_dir()


def test_a_dotted_projects_root_from_an_older_config_is_replaced_with_a_note(world):  # noqa: F811
    world.publish()
    make_ghidra(world.home / "ghidra", "12.1.4")
    make_jdk(world.home / "ghidra" / "jdk-21.0.12.1+1", "21.0.12.1")
    world.ctx.jdk_parents.append(world.home / "ghidra")
    world.data.mkdir(parents=True, exist_ok=True)
    (world.data / "config.json").write_text(json.dumps(
        {"projects_root": str(world.data / "projects"), "open_roots": [str(world.home)]}))
    assert world.run("install", "--yes", "--ghidra-version", "12.1.4") == gsetup.EXIT_OK
    config = json.loads((world.data / "config.json").read_text())
    assert dotted_element(Path(config["projects_root"])) is None
    assert config["open_roots"] == [str(world.home)]  # the rest of the file is kept
    assert "starting with a dot" in world.text


def test_a_clean_projects_root_from_the_config_is_kept(world):  # noqa: F811
    world.publish()
    make_ghidra(world.home / "ghidra", "12.1.4")
    make_jdk(world.home / "ghidra" / "jdk-21.0.12.1+1", "21.0.12.1")
    world.ctx.jdk_parents.append(world.home / "ghidra")
    mine = world.home / "mine" / "projects"
    world.data.mkdir(parents=True, exist_ok=True)
    (world.data / "config.json").write_text(json.dumps({"projects_root": str(mine)}))
    assert world.run("install", "--yes", "--ghidra-version", "12.1.4") == gsetup.EXIT_OK
    assert json.loads((world.data / "config.json").read_text())["projects_root"] == str(mine)


def test_setup_refuses_a_dotted_projects_root_given_on_the_command_line(world):  # noqa: F811
    world.publish()
    make_ghidra(world.home / "ghidra", "12.1.4")
    make_jdk(world.home / "ghidra" / "jdk-21.0.12.1+1", "21.0.12.1")
    world.ctx.jdk_parents.append(world.home / "ghidra")
    code = world.run("install", "--yes", "--ghidra-version", "12.1.4",
                     "--projects-root", str(world.home / ".hidden" / "p"))
    assert code == gsetup.EXIT_BLOCKED
    assert ".hidden" in world.text and not (world.data / "config.json").exists()


def test_server_refuses_a_dotted_projects_root_at_start(headless_run, tmp_path, caplog):  # noqa: F811
    with pytest.raises(SystemExit) as exit_info:
        headless_run("--projects-root", str(tmp_path / ".dotted" / "projects"))
    assert exit_info.value.code == 1
    assert ".dotted" in caplog.text and "projects-root" in caplog.text
    assert not (tmp_path / ".dotted").exists()  # nothing created


def test_server_refuses_a_dotted_projects_root_from_the_config(headless_run, tmp_path, caplog):  # noqa: F811
    config_path = tmp_path / "config.json"
    write_config(config_path, tmp_path, projects_root=str(tmp_path / ".old" / "projects"))
    with pytest.raises(SystemExit):
        headless_run("--config", str(config_path))
    assert ".old" in caplog.text


def test_open_project_names_the_folder_instead_of_a_java_error(tmp_path, monkeypatch):
    # the check comes before pyghidra is even imported, so this runs without Ghidra
    session = HeadlessSession(
        HeadlessOptions(binary=tmp_path / "a.bin", project_dir=tmp_path / ".p" / "x"),
        DeferredBackend(1, 1, 1))
    with pytest.raises(HeadlessError, match=r"\.p"):
        session._open_project()


def test_a_java_refusal_that_slips_through_is_translated(tmp_path, monkeypatch):
    import sys
    import types

    fake = types.ModuleType("pyghidra")

    def open_project(*_a, **_k):
        raise RuntimeError("java.lang.IllegalArgumentException: Path element starting with '.' "
                           "is not permitted")

    fake.open_project = open_project
    monkeypatch.setitem(sys.modules, "pyghidra", fake)
    monkeypatch.setattr(headless_module, "dotted_element", lambda p: None)  # bypass the early check
    session = HeadlessSession(
        HeadlessOptions(binary=tmp_path / "a.bin", project_dir=tmp_path / "x"),
        DeferredBackend(1, 1, 1))
    with pytest.raises(HeadlessError, match="does not allow"):
        session._open_project()
