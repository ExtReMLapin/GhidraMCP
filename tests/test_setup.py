"""Tests for `ghidra-mcp setup` and for the server's --config option. No network, no big files:
Ghidra trees, JDKs and archives are tiny fakes, and every network access goes through FakeNet."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import socket
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from ghidra_mcp import cli
from ghidra_mcp import setup as gsetup
from ghidra_mcp import setup_net
from ghidra_mcp.setup import Context, run_setup
from ghidra_mcp.setup_net import NetError

NSA_API = "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases"
FORK_API = "https://api.github.com/repos/ExtReMLapin/GhidraMCP/releases/latest"
RAW = "https://raw.githubusercontent.com/NationalSecurityAgency/ghidra"
DL = "https://downloads.example.test"


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("real network access attempted in a unit test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# ---- builders ---------------------------------------------------------------------------------


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def make_ghidra(parent: Path, version: str, java_min: int = 21, java_max: str = "") -> Path:
    root = parent / f"ghidra_{version}_PUBLIC"
    (root / "Ghidra").mkdir(parents=True)
    (root / "Ghidra" / "application.properties").write_text(
        f"application.name=Ghidra\napplication.version={version}\n"
        f"application.java.min={java_min}\napplication.java.max={java_max}\n"
    )
    return root


def make_jdk(path: Path, version: str, javac: bool = True) -> Path:
    (path / "bin").mkdir(parents=True)
    (path / "bin" / "java.exe").write_bytes(b"")
    if javac:
        (path / "bin" / "javac.exe").write_bytes(b"")
    (path / "release").write_text(f'IMPLEMENTOR="Test"\nJAVA_VERSION="{version}"\n')
    return path


def ghidra_zip(version: str, java_min: int) -> bytes:
    top = f"ghidra_{version}_PUBLIC"
    return make_zip({
        f"{top}/Ghidra/application.properties":
            f"application.version={version}\napplication.java.min={java_min}\n".encode(),
        f"{top}/ghidraRun.bat": b"@echo off\n",
    })


def jar_bytes() -> bytes:
    return make_zip({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"})


def ext_zip(extra: dict[str, bytes] | None = None) -> bytes:
    members = {"GhidraMCP/extension.properties": b"name=GhidraMCP\n",
               "GhidraMCP/lib/GhidraMCP.jar": jar_bytes()}
    members.update(extra or {})
    return make_zip(members)


def jdk_zip(feature: int) -> bytes:
    top = f"jdk-{feature}.0.1+1"
    return make_zip({
        f"{top}/bin/java.exe": b"", f"{top}/bin/javac.exe": b"",
        f"{top}/release": f'JAVA_VERSION="{feature}.0.1"\n'.encode(),
    })


class FakeNet:
    """Replaces the network. `routes` maps URL -> JSON value or text; `files` URL -> bytes."""

    def __init__(self):
        self.routes: dict[str, object] = {}
        self.files: dict[str, bytes] = {}
        self.calls: list[tuple[str, str]] = []
        self.fail_download: set[str] = set()

    def get_json(self, url):
        self.calls.append(("json", url))
        if url not in self.routes:
            raise NetError(f"{url}: HTTP 404")
        return copy.deepcopy(self.routes[url])

    def get_text(self, url):
        self.calls.append(("text", url))
        if url not in self.routes:
            raise NetError(f"{url}: HTTP 404")
        return self.routes[url]

    def download(self, url, dest, expected_size=None, progress=None):
        self.calls.append(("download", url))
        data = self.files[url]
        with open(dest, "xb") as out:
            if url in self.fail_download:
                out.write(data[: len(data) // 2])  # leaves a partial file behind
                raise NetError(f"{url}: connection reset")
            out.write(data)
        return sha(data)

    @property
    def downloads(self) -> list[str]:
        return [url for kind, url in self.calls if kind == "download"]


def asset_json(name: str, data: bytes, digest: bool = True) -> dict:
    item = {"name": name, "browser_download_url": f"{DL}/{name}", "size": len(data)}
    if digest:
        item["digest"] = "sha256:" + sha(data)
    return item


class World:
    """A temporary home directory, a fake network and a Context wired to both."""

    def __init__(self, tmp_path: Path):
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.net = FakeNet()
        self.out = io.StringIO()
        self.data = self.home / ".ghidra-mcp"
        self.ctx = Context(
            net=self.net, env={}, home=self.home, system="windows", arch="x64",
            data_dir=self.data, ghidra_parents=[self.home],
            jdk_parents=[self.home / "jdks", self.data / "jdk"], out=self.out,
            which=lambda name: "/bin/uv", disk_free=lambda path: 100 << 30,
            dist_version=lambda name: "1.0", python="3.12.0",
            now=lambda: datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        )

    def run(self, *argv: str) -> int:
        self.out.seek(0)
        self.out.truncate()
        return run_setup(list(argv), self.ctx)

    @property
    def text(self) -> str:
        return self.out.getvalue()

    def snapshot(self) -> dict[str, str]:
        return {
            str(p.relative_to(self.home)): (sha(p.read_bytes()) if p.is_file() else "dir")
            for p in sorted(self.home.rglob("*"))
        }

    def publish(
        self,
        ghidras: dict[str, int] | None = None,
        *,
        digest: bool = True,
        sums: bool = False,
        fork_tag: str = "v2.1.0",
        temurin_checksum: bool = True,
    ) -> None:
        """Publishes fake releases: Ghidra versions (-> required Java), the fork's extension
        zips (one per version), and Temurin JDKs 21 and 25."""
        ghidras = ghidras or {"12.1.4": 21, "12.2": 25}
        routes, files = self.net.routes, self.net.files
        latest = max(ghidras, key=gsetup.version_tuple)
        for version, java_min in ghidras.items():
            data = ghidra_zip(version, java_min)
            name = f"ghidra_{version}_PUBLIC_20260921.zip"
            release = {"tag_name": f"Ghidra_{version}_build",
                       "assets": [asset_json(name, data, digest)]}
            files[f"{DL}/{name}"] = data
            routes[f"{NSA_API}/tags/Ghidra_{version}_build"] = release
            if version == latest:
                routes[f"{NSA_API}/latest"] = release
            routes[f"{RAW}/Ghidra_{version}_build/Ghidra/application.properties"] = (
                f"application.version={version}\napplication.java.min={java_min}\n"
                "application.java.max=\n"
            )
        assets, lines = [], []
        for version in ghidras:
            data = ext_zip()
            name = f"ghidra_{version}_PUBLIC_20261201_GhidraMCP.zip"
            files[f"{DL}/{name}"] = data
            assets.append(asset_json(name, data, digest))
            lines.append(f"{sha(data)}  {name}")
        assets.append(asset_json("ghidra_mcp-2.1.0-py3-none-any.whl", b"wheel", digest))
        if sums:
            routes[f"{DL}/SHA256SUMS.txt"] = "\n".join(lines) + "\n"
            assets.append({"name": "SHA256SUMS.txt", "browser_download_url": f"{DL}/SHA256SUMS.txt"})
        routes[FORK_API] = {"tag_name": fork_tag, "assets": assets}
        for feature in (21, 25):
            data = jdk_zip(feature)
            name = f"OpenJDK{feature}U-jdk_x64_windows_hotspot_{feature}.0.1_1.zip"
            files[f"{DL}/{name}"] = data
            package = {"name": name, "link": f"{DL}/{name}", "size": len(data)}
            if temurin_checksum:
                package["checksum"] = sha(data)
            routes[
                f"https://api.adoptium.net/v3/assets/latest/{feature}/hotspot"
                "?architecture=x64&image_type=jdk&os=windows&vendor=eclipse"
            ] = [{"release_name": f"jdk-{feature}.0.1+1",
                  "binary": {"image_type": "jdk", "os": "windows", "architecture": "x64",
                             "package": package}}]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def step_kinds(plan) -> list[str]:
    return [s.kind for s in plan.steps]


def plan_for(world: World, *argv: str):
    args = gsetup.build_setup_parser().parse_args(["check", *argv])
    inv = gsetup.inspect_local(world.ctx)
    remote = gsetup.gather_remote(world.ctx)
    return gsetup.make_plan(world.ctx, inv, remote, gsetup._options(args))


# ---- small helpers ----------------------------------------------------------------------------


def test_java_major_and_requirement():
    assert gsetup.java_major("21.0.12.1") == 21
    assert gsetup.java_major("1.8.0_292") == 8
    assert gsetup.java_major("25") == 25
    assert gsetup.java_major("") is None
    req = gsetup.JavaRequirement.from_properties(
        {"application.java.min": "21", "application.java.max": ""})
    assert req.accepts(21) and req.accepts(25) and not req.accepts(17)
    capped = gsetup.JavaRequirement.from_properties(
        {"application.java.min": "21", "application.java.max": "21"})
    assert capped.accepts(21) and not capped.accepts(25)
    assert not capped.accepts(None)


def test_parse_sha256sums():
    good = "a" * 64
    assert gsetup.parse_sha256sums(f"{good}  x.zip\n{good} *y.zip\njunk\n") == {
        "x.zip": good, "y.zip": good}


# ---- local inspection -------------------------------------------------------------------------


def test_finds_several_ghidras_newest_first_and_nested(world):
    make_ghidra(world.home / "ghidra", "12.1.4")  # ~/ghidra/ghidra_12.1.4_PUBLIC (nested)
    make_ghidra(world.home, "12.2", java_min=25)  # ~/ghidra_12.2_PUBLIC
    make_ghidra(world.data / "ghidra", "11.0")  # downloaded by this tool
    (world.home / "ghidra" / "projects").mkdir()  # not a Ghidra, must be ignored
    found = gsetup.find_ghidras(world.ctx)
    assert [g.version for g in found] == ["12.2", "12.1.4", "11.0"]
    assert found[0].requirement.min == 25


def test_ghidra_install_dir_env_is_found_once(world):
    root = make_ghidra(world.home / "elsewhere", "12.1.4")
    make_ghidra(world.home, "12.1.4")
    world.ctx.env = {"GHIDRA_INSTALL_DIR": str(root)}
    assert [g.path for g in gsetup.find_ghidras(world.ctx)].count(root) == 1


def test_jdk_detection_reads_release_file_and_ignores_jre(world):
    make_jdk(world.home / "jdks" / "jdk-21", "21.0.5")
    make_jdk(world.home / "jdks" / "jre-17", "17.0.1", javac=False)
    jdks = {j.path.name: j for j in gsetup.find_jdks(world.ctx)}
    assert jdks["jdk-21"].major == 21 and jdks["jdk-21"].has_javac
    assert not jdks["jre-17"].has_javac


def test_jdk_choice_follows_min_and_max(world):
    j21 = make_jdk(world.home / "jdks" / "a21", "21.0.5")
    j25 = make_jdk(world.home / "jdks" / "a25", "25.0.1")
    make_jdk(world.home / "jdks" / "b17", "17.0.9")
    jdks = gsetup.find_jdks(world.ctx)
    choose = gsetup.choose_jdk
    assert choose(jdks, gsetup.JavaRequirement(21, None)).path == j21  # closest to the minimum
    assert choose(jdks, gsetup.JavaRequirement(25, None)).path == j25
    assert choose(jdks, gsetup.JavaRequirement(21, 21)).path == j21
    assert choose(jdks, gsetup.JavaRequirement(22, 24)) is None
    assert choose(jdks, gsetup.JavaRequirement(26, None)) is None


# ---- planning ---------------------------------------------------------------------------------


def test_selects_extension_zip_matching_the_ghidra_version(world):
    world.publish()
    make_ghidra(world.home / "ghidra", "12.1.4")
    make_ghidra(world.home / "ghidra", "12.2", java_min=25)
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    make_jdk(world.home / "jdks" / "j25", "25.0.1")
    plan = plan_for(world, "--ghidra-version", "12.1.4")
    ext = next(s for s in plan.steps if s.kind == "extension")
    assert ext.asset.name == "ghidra_12.1.4_PUBLIC_20261201_GhidraMCP.zip"
    assert plan.ghidra_version == "12.1.4"
    assert plan.jdk_dir.name == "j21"
    plan = plan_for(world)  # no choice: the newest Ghidra the fork supports
    assert plan.ghidra_version == "12.2"
    assert next(s for s in plan.steps if s.kind == "extension").asset.name.startswith("ghidra_12.2_")
    assert plan.jdk_dir.name == "j25"


def test_downloads_ghidra_and_matching_jdk_when_nothing_is_installed(world):
    world.publish()
    plan = plan_for(world, "--ghidra-version", "12.2")
    assert step_kinds(plan) == ["ghidra", "jdk", "extension", "projects", "config"]
    jdk_step = plan.steps[1]
    assert "OpenJDK25U" in jdk_step.url  # the Java version is read from Ghidra 12.2, not assumed
    assert plan.requirement.min == 25
    assert plan.required_bytes > 0


def test_newer_jdk_is_not_used_when_ghidra_caps_java(world):
    world.publish({"12.2": 21})
    world.net.routes[f"{RAW}/Ghidra_12.2_build/Ghidra/application.properties"] = (
        "application.version=12.2\napplication.java.min=21\napplication.java.max=21\n")
    make_ghidra(world.home, "12.2", java_min=21, java_max="21")
    make_jdk(world.home / "jdks" / "only25", "25.0.1")
    plan = plan_for(world)
    assert "jdk" in step_kinds(plan) and "OpenJDK21U" in plan.steps[0].url


def test_explicit_jdk_dir_must_satisfy_ghidra(world):
    world.publish()
    make_ghidra(world.home, "12.2", java_min=25)
    old = make_jdk(world.home / "old", "21.0.5")
    plan = plan_for(world, "--jdk-dir", str(old))
    assert plan.blocked and "needs" in plan.problems[0]


def test_no_ghidra_download_blocks_instead_of_downloading(world):
    world.publish()
    plan = plan_for(world, "--no-ghidra-download")
    assert plan.blocked and not plan.downloads


def test_ghidra_version_the_fork_does_not_publish_is_refused(world):
    world.publish({"12.1.4": 21})
    plan = plan_for(world, "--ghidra-version", "13.0")
    assert plan.blocked and "13.0" in plan.problems[0]


def test_not_enough_disk_blocks(world):
    world.publish()
    world.ctx.disk_free = lambda path: 1 << 20
    plan = plan_for(world, "--ghidra-version", "12.2")
    assert any("disk space" in p for p in plan.problems)


# ---- checksums --------------------------------------------------------------------------------


def test_no_checksum_anywhere_refuses_everything(world):
    world.publish(digest=False)
    plan = plan_for(world, "--ghidra-version", "12.2")
    assert plan.blocked and not plan.steps
    assert world.run("install", "--yes", "--ghidra-version", "12.2") == gsetup.EXIT_BLOCKED
    assert world.net.downloads == []
    assert not world.data.exists()


def test_fork_checksum_falls_back_to_sha256sums_file(world):
    world.publish(digest=False, sums=True)
    make_ghidra(world.home, "12.1.4")
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    # Ghidra's own asset still has no digest, but it is installed: only the extension is needed.
    plan = plan_for(world)
    ext = next(s for s in plan.steps if s.kind == "extension")
    assert ext.asset.sha256 == sha(world.net.files[ext.url])
    assert not plan.blocked


def test_missing_temurin_checksum_refuses_the_jdk(world):
    world.publish(temurin_checksum=False)
    make_ghidra(world.home, "12.1.4")
    plan = plan_for(world)
    assert plan.blocked and "checksum" in plan.problems[0]


def test_wrong_checksum_is_refused_and_leaves_nothing_behind(world):
    world.publish()
    make_ghidra(world.home, "12.1.4")
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    ext_url = next(u for u in world.net.files if u.endswith("12.1.4_PUBLIC_20261201_GhidraMCP.zip"))
    world.net.files[ext_url] = ext_zip({"GhidraMCP/evil.txt": b"tampered"})
    assert world.run("install", "--yes") == gsetup.EXIT_ERROR
    assert "SHA-256 mismatch" in world.text
    assert not (world.data / "extension").exists()
    assert not list(world.data.glob(".tmp-*")) and not (world.data / "config.json").exists()


def test_partial_download_is_removed(world):
    world.publish()
    make_ghidra(world.home, "12.1.4")
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    ext_url = next(u for u in world.net.files if "12.1.4_PUBLIC_20261201" in u)
    world.net.fail_download.add(ext_url)
    assert world.run("install", "--yes") == gsetup.EXIT_ERROR
    assert "download failed" in world.text
    assert not world.data.exists()  # nothing at all, not even the data directory


def test_failure_in_a_later_step_keeps_earlier_complete_steps_only(world):
    world.publish()
    ext_url = next(u for u in world.net.files if "12.2_PUBLIC_20261201" in u)
    world.net.files[ext_url] = b"not what the digest says"
    assert world.run("install", "--yes", "--ghidra-version", "12.2") == gsetup.EXIT_ERROR
    assert (world.data / "ghidra" / "ghidra_12.2_PUBLIC" / "Ghidra" / "application.properties").is_file()
    assert (world.data / "jdk" / "jdk-25.0.1+1" / "bin" / "java.exe").is_file()
    assert not list(world.data.glob(".tmp-*"))
    assert not (world.data / "config.json").exists()
    assert not (world.data / "extension").exists()


# ---- safe extraction --------------------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "../evil.txt", "a/../../evil.txt", "/abs/evil.txt", "C:/evil.txt", "..\\evil.txt",
    "a/b:stream",
])
def test_zip_slip_member_names_are_refused(tmp_path, name):
    archive = make_zip({"ok.txt": b"x", name: b"boom"})
    dest = tmp_path / "out"
    with zipfile.ZipFile(io.BytesIO(archive)) as zf, pytest.raises(gsetup.UnsafeArchive):
        gsetup.safe_extract_zip(zf, dest, 1 << 20)
    assert not (tmp_path / "evil.txt").exists()
    assert not dest.exists() or not any(dest.rglob("*.txt"))  # refused before extracting anything


def test_zip_size_limit(tmp_path):
    archive = make_zip({"big.bin": b"0" * 4096})
    with zipfile.ZipFile(io.BytesIO(archive)) as zf, pytest.raises(gsetup.UnsafeArchive):
        gsetup.safe_extract_zip(zf, tmp_path / "out", 1024)


def test_tar_with_escaping_symlink_is_refused(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tf:
        link = tarfile.TarInfo("jdk/link")
        link.type, link.linkname = tarfile.SYMTYPE, "../../outside"
        tf.addfile(link)
    buffer.seek(0)
    with tarfile.open(fileobj=buffer, mode="r:gz") as tf, pytest.raises(gsetup.UnsafeArchive):
        gsetup.safe_extract_tar(tf, tmp_path / "out", 1 << 20)


def test_install_refuses_extension_zip_with_zip_slip(world):
    world.publish()
    make_ghidra(world.home, "12.1.4")
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    bad = ext_zip({"../../escaped.txt": b"boom"})
    name = "ghidra_12.1.4_PUBLIC_20261201_GhidraMCP.zip"
    world.net.files[f"{DL}/{name}"] = bad
    release = world.net.routes[FORK_API]
    next(a for a in release["assets"] if a["name"] == name)["digest"] = "sha256:" + sha(bad)
    assert world.run("install", "--yes") == gsetup.EXIT_ERROR
    assert "unsafe path" in world.text
    assert not (world.home.parent / "escaped.txt").exists()
    assert not (world.data / "extension").exists()


def test_install_refuses_archive_that_is_not_the_announced_ghidra(world):
    world.publish({"12.2": 25})
    name = "ghidra_12.2_PUBLIC_20260921.zip"
    wrong = ghidra_zip("12.1.4", 21)
    world.net.files[f"{DL}/{name}"] = wrong
    release = world.net.routes[f"{NSA_API}/tags/Ghidra_12.2_build"]
    release["assets"][0]["digest"] = "sha256:" + sha(wrong)
    assert world.run("install", "--yes", "--ghidra-version", "12.2") == gsetup.EXIT_ERROR
    assert "not Ghidra 12.2" in world.text
    assert not (world.data / "ghidra").exists()


# ---- check / install behaviour ----------------------------------------------------------------


def test_check_writes_nothing_and_downloads_nothing(world):
    world.publish()
    make_ghidra(world.home / "ghidra", "12.1.4")
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    before = world.snapshot()
    assert world.run("check") == gsetup.EXIT_OK
    assert world.snapshot() == before
    assert not world.data.exists()
    assert world.net.downloads == []
    for expected in ("System", "Disk", "uv", "Ghidra", "Latest Ghidra", "Fork extensions", "JDK",
                     "Extension", "Projects", "Would do", "ghidra_12.1.4_PUBLIC_20261201_GhidraMCP.zip"):
        assert expected in world.text


def test_check_json_is_parseable_and_read_only(world):
    world.publish()
    make_ghidra(world.home, "12.1.4")
    before = world.snapshot()
    assert world.run("check", "--json", "--ghidra-version", "12.1.4") == gsetup.EXIT_OK
    data = json.loads(world.text)
    assert data["ready"] is False and data["blocked"] is False
    kinds = [s["kind"] for s in data["plan"]["steps"]]
    assert "extension" in kinds and "jdk" in kinds
    assert all("destination" in s for s in data["plan"]["steps"])
    assert world.snapshot() == before and world.net.downloads == []


def test_check_offline_makes_no_network_call(world):
    make_ghidra(world.home, "12.1.4")
    assert world.run("check", "--offline") == gsetup.EXIT_BLOCKED  # no extension jar known offline
    assert world.net.calls == []


def test_check_reports_network_failure_without_crashing(world):
    make_ghidra(world.home, "12.1.4")  # FakeNet has no routes: every request fails
    assert world.run("check") == gsetup.EXIT_BLOCKED
    assert "Network" in world.text and "HTTP 404" in world.text


def test_install_without_yes_changes_nothing_and_has_a_dedicated_exit_code(world):
    world.publish()
    make_ghidra(world.home, "12.1.4")
    before = world.snapshot()
    assert world.run("install") == gsetup.EXIT_NEEDS_CONSENT == 3
    assert world.snapshot() == before
    assert world.net.downloads == []
    assert "--yes" in world.text


def test_full_install_writes_expected_tree_and_config(world):
    world.publish()
    assert world.run("install", "--yes") == gsetup.EXIT_OK
    ghidra = world.data / "ghidra" / "ghidra_12.2_PUBLIC"  # newest version the fork supports
    jdk = world.data / "jdk" / "jdk-25.0.1+1"
    jar = world.data / "extension" / "12.2" / "GhidraMCP.jar"
    assert (ghidra / "Ghidra" / "application.properties").is_file()
    assert zipfile.is_zipfile(jar)
    assert not list(world.data.glob(".tmp-*"))
    config = json.loads((world.data / "config.json").read_text())
    assert config == {
        "ghidra_install_dir": str(ghidra),
        "java_home": str(jdk),
        "extension_jar": str(jar),
        "projects_root": str(world.home / "ghidra-mcp" / "projects"),
        "open_roots": [],
        "installed_at": "2026-01-02T03:04:05+00:00",
        "versions": {"ghidra": "12.2", "java": "25.0.1", "extension_release": "v2.1.0",
                     "ghidra_mcp": gsetup.__version__},
    }
    assert (world.home / "ghidra-mcp" / "projects").is_dir()
    # Idempotent: a second run has nothing to do and `check` says ready.
    downloads = list(world.net.downloads)
    assert world.run("install", "--yes") == gsetup.EXIT_OK
    assert "Nothing to do" in world.text and world.net.downloads == downloads
    assert world.run("check") == gsetup.EXIT_OK and "Result: ready" in world.text
    assert world.run("status") == gsetup.EXIT_OK and str(jar) in world.text


def test_install_reuses_existing_ghidra_and_jdk_and_shared_projects_dir(world):
    world.publish()
    ghidra = make_ghidra(world.home / "ghidra", "12.1.4")
    jdk = make_jdk(world.home / "ghidra" / "jdk-21.0.12.1+1", "21.0.12.1")
    (world.home / "ghidra" / "projects").mkdir()
    world.ctx.jdk_parents.append(world.home / "ghidra")
    assert world.run("install", "--yes", "--ghidra-version", "12.1.4") == gsetup.EXIT_OK
    assert [u.rsplit("/", 1)[1] for u in world.net.downloads] == [
        "ghidra_12.1.4_PUBLIC_20261201_GhidraMCP.zip"]
    config = json.loads((world.data / "config.json").read_text())
    assert config["ghidra_install_dir"] == str(ghidra)
    assert config["java_home"] == str(jdk)
    assert config["projects_root"] == str(world.home / "ghidra" / "projects")
    assert not (world.data / "ghidra").exists() and not (world.data / "jdk").exists()


def test_new_fork_release_updates_the_extension_and_keeps_open_roots(world):
    world.publish()
    make_ghidra(world.home, "12.1.4")
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    assert world.run("install", "--yes") == gsetup.EXIT_OK
    config_path = world.data / "config.json"
    config = json.loads(config_path.read_text())
    config["open_roots"] = ["D:/samples"]
    config_path.write_text(json.dumps(config))
    world.publish(fork_tag="v2.2.0")
    assert world.run("install", "--yes") == gsetup.EXIT_OK
    updated = json.loads(config_path.read_text())
    assert updated["versions"]["extension_release"] == "v2.2.0"
    assert updated["open_roots"] == ["D:/samples"]


def test_install_does_not_touch_anything_outside_announced_destinations(world):
    world.publish()
    make_ghidra(world.home, "12.1.4")
    make_jdk(world.home / "jdks" / "j21", "21.0.5")
    (world.home / "other.txt").write_text("keep")
    before = {k: v for k, v in world.snapshot().items() if not k.startswith((".ghidra-mcp", "ghidra-mcp"))}
    assert world.run("install", "--yes") == gsetup.EXIT_OK
    after = {k: v for k, v in world.snapshot().items() if not k.startswith((".ghidra-mcp", "ghidra-mcp"))}
    assert after == before


def test_status_without_config_is_a_clear_error(world):
    assert world.run("status") == gsetup.EXIT_ERROR
    assert "ghidra-mcp setup check" in world.text


# ---- network layer ----------------------------------------------------------------------------


class _Response:
    def __init__(self, data: bytes, chunk: int = 4):
        self._data, self._chunk = io.BytesIO(data), chunk

    def read(self, n=-1):
        return self._data.read(min(n, self._chunk) if n and n > 0 else self._chunk)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_urllib_download_streams_hashes_and_cleans_up(tmp_path, monkeypatch):
    net = setup_net.UrllibNet()
    payload = b"0123456789" * 10
    monkeypatch.setattr(net, "_open", lambda url, accept: _Response(payload))
    dest = tmp_path / "f.bin"
    assert net.download("https://x.test/f", dest, len(payload)) == sha(payload)
    assert dest.read_bytes() == payload
    # truncated: announced size is larger than what arrives -> error and no partial file
    dest2 = tmp_path / "g.bin"
    with pytest.raises(NetError, match="truncated"):
        net.download("https://x.test/f", dest2, len(payload) + 1)
    assert not dest2.exists()
    # more data than announced -> error and no partial file
    dest3 = tmp_path / "h.bin"
    with pytest.raises(NetError, match="more data"):
        net.download("https://x.test/f", dest3, 10)
    assert not dest3.exists()
    # an existing file is never overwritten
    with pytest.raises(NetError, match="already exists"):
        net.download("https://x.test/f", dest, None)
    assert dest.read_bytes() == payload


def test_urllib_refuses_plain_http_and_http_redirects():
    net = setup_net.UrllibNet()
    with pytest.raises(NetError, match="non-HTTPS"):
        net.get_text("http://example.test/x")
    handler = setup_net._HttpsOnlyRedirects()
    with pytest.raises(NetError, match="non-HTTPS"):
        handler.redirect_request(None, None, 302, "Found", {}, "http://evil.test/x")


def test_tls_verification_is_never_disabled():
    context = setup_net.make_ssl_context()
    assert context.verify_mode.name == "CERT_REQUIRED"
    assert context.check_hostname is True


# ---- the server reads the config --------------------------------------------------------------


@pytest.fixture
def headless_run(monkeypatch):
    """cli.main(...) in headless mode with a fake session; records what the session was given
    and the JAVA_HOME seen at the moment the JVM would start."""
    from ghidra_mcp import headless as headless_module

    monkeypatch.setenv("JAVA_HOME", "original-java-home")  # restored by monkeypatch afterwards
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    monkeypatch.delenv("GHIDRA_MCP_EXTENSION_JAR", raising=False)
    seen = SimpleNamespace(options=None, session=None, java_home=None)

    class Session:
        def __init__(self, options, backend):
            self.options, self.projects_root, self.open_roots = options, None, []
            seen.options, seen.session = options, self

        def start(self):
            seen.java_home = os.environ.get("JAVA_HOME")

        def run(self):
            pass

        def close(self):
            pass

        def request_stop(self):
            pass

    monkeypatch.setattr(headless_module, "HeadlessSession", Session)
    monkeypatch.setattr(headless_module, "protect_stdout", lambda: None)
    monkeypatch.setattr(cli, "create_server", lambda *a, **k: None)
    monkeypatch.setattr(cli, "serve", lambda *a: None)
    monkeypatch.setattr(cli.threading, "Thread", lambda **kw: SimpleNamespace(start=kw["target"]))
    monkeypatch.setattr(cli.os, "_exit", lambda code: None)

    def run(*argv):
        cli.main(["--headless", *argv])
        return seen

    return run


def write_config(path: Path, tmp_path: Path, **overrides) -> dict:
    jdk = tmp_path / "cfg-jdk"
    jdk.mkdir(exist_ok=True)
    (tmp_path / "cfg-root").mkdir(exist_ok=True)
    config = {
        "ghidra_install_dir": str(tmp_path / "cfg-ghidra"),
        "java_home": str(jdk),
        "extension_jar": str(tmp_path / "cfg.jar"),
        "projects_root": str(tmp_path / "cfg-projects"),
        "open_roots": [str(tmp_path / "cfg-root")],
        "installed_at": "2026-01-02T03:04:05+00:00",
        "versions": {},
    }
    config.update(overrides)
    path.write_text(json.dumps(config))
    return config


def test_written_config_is_read_back_by_the_server(world, headless_run, tmp_path):
    world.publish()
    assert world.run("install", "--yes") == gsetup.EXIT_OK
    written = json.loads((world.data / "config.json").read_text())
    seen = headless_run("--config", str(world.data / "config.json"))
    assert seen.options.ghidra_install_dir == Path(written["ghidra_install_dir"])
    assert seen.options.extension_jar == Path(written["extension_jar"])
    assert seen.session.projects_root == Path(written["projects_root"]).resolve()
    assert seen.java_home == written["java_home"]


def test_command_line_wins_over_config(headless_run, tmp_path):
    config_path = tmp_path / "config.json"
    cfg = write_config(config_path, tmp_path)
    own = tmp_path / "own"
    own.mkdir()
    seen = headless_run(
        "--config", str(config_path),
        "--ghidra-install-dir", str(tmp_path / "cli-ghidra"),
        "--extension-jar", str(tmp_path / "cli.jar"),
        "--projects-root", str(tmp_path / "cli-projects"),
        "--open-root", str(own),
    )
    assert seen.options.ghidra_install_dir == tmp_path / "cli-ghidra"
    assert seen.options.extension_jar == tmp_path / "cli.jar"
    assert seen.session.projects_root == (tmp_path / "cli-projects").resolve()
    assert seen.session.open_roots == [own.resolve()]
    assert seen.java_home == cfg["java_home"]  # no command-line equivalent: the file's value


def test_config_open_roots_and_defaults_apply_without_cli_options(headless_run, tmp_path):
    config_path = tmp_path / "config.json"
    write_config(config_path, tmp_path)
    seen = headless_run("--config", str(config_path))
    assert seen.session.open_roots == [(tmp_path / "cfg-root").resolve()]
    assert seen.options.ghidra_install_dir == tmp_path / "cfg-ghidra"


def test_environment_variables_win_over_config(headless_run, monkeypatch, tmp_path):
    config_path = tmp_path / "config.json"
    write_config(config_path, tmp_path)
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(tmp_path / "env-ghidra"))
    monkeypatch.setenv("GHIDRA_MCP_EXTENSION_JAR", str(tmp_path / "env.jar"))
    seen = headless_run("--config", str(config_path))
    assert seen.options.ghidra_install_dir is None  # left to PyGhidra, which reads the variable
    assert seen.options.extension_jar is None  # left to HeadlessSession, which reads the variable


def test_java_home_is_set_before_the_jvm_starts_and_only_in_this_process(headless_run, tmp_path):
    config_path = tmp_path / "config.json"
    cfg = write_config(config_path, tmp_path)
    seen = headless_run("--config", str(config_path))
    assert seen.java_home == cfg["java_home"]  # recorded inside session.start()
    assert not (tmp_path / "launch.properties").exists()


def test_default_config_is_used_when_present_and_ignored_when_absent(headless_run, tmp_path):
    seen = headless_run()  # conftest points GHIDRA_MCP_HOME at an empty directory
    assert seen.options.ghidra_install_dir is None and seen.java_home == "original-java-home"
    home = Path(os.environ["GHIDRA_MCP_HOME"])
    write_config(home / "config.json", tmp_path)
    seen = headless_run()
    assert seen.options.ghidra_install_dir == tmp_path / "cfg-ghidra"
    # --config with no value means the default path
    seen = headless_run("--config")
    assert seen.options.extension_jar == tmp_path / "cfg.jar"


def test_explicit_missing_config_is_a_clear_error(headless_run, tmp_path, caplog):
    with pytest.raises(SystemExit) as exit_info:
        headless_run("--config", str(tmp_path / "missing.json"))
    assert exit_info.value.code == 1
    assert "ghidra-mcp setup check" in caplog.text and "missing.json" in caplog.text


def test_explicit_unreadable_config_is_a_clear_error(headless_run, tmp_path, caplog):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(SystemExit):
        headless_run("--config", str(bad))
    assert "not valid JSON" in caplog.text and "ghidra-mcp setup check" in caplog.text
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"open_roots": "nope"}))
    with pytest.raises(SystemExit):
        headless_run("--config", str(wrong))


def test_config_with_missing_java_home_directory_does_not_set_it(headless_run, tmp_path):
    config_path = tmp_path / "config.json"
    write_config(config_path, tmp_path, java_home=str(tmp_path / "gone"))
    seen = headless_run("--config", str(config_path))
    assert seen.java_home == "original-java-home"


# ---- the existing CLI is unchanged ------------------------------------------------------------


def test_existing_cli_defaults_and_options_unchanged():
    args = cli.build_parser().parse_args(["--headless", "--binary", "x", "--read-only"])
    assert args.headless and args.read_only and args.config is None
    assert args.open_root == [] and args.projects_root is None and args.extension_jar is None


def test_setup_is_dispatched_only_as_first_argument(monkeypatch):
    calls = []
    monkeypatch.setattr(gsetup, "run_setup", lambda argv: calls.append(list(argv)) or 0)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["setup", "check", "--offline"])
    assert exit_info.value.code == 0 and calls == [["check", "--offline"]]
    # not first: the normal parser rejects the stray word instead of running setup
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--read-only", "setup"])
    assert exit_info.value.code == 2 and len(calls) == 1


def test_help_mentions_setup_and_config(capsys):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--help"])
    out = capsys.readouterr().out
    assert "ghidra-mcp setup check" in out and "--config" in out
