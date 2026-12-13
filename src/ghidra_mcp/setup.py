"""`ghidra-mcp setup`: check, install and inspect what headless mode needs.

Headless mode needs three things: a Ghidra installation, a JDK that this Ghidra accepts, and the
GhidraMCP extension jar built for that exact Ghidra version. This command finds them or, with
explicit consent, downloads them below ~/.ghidra-mcp (override with $GHIDRA_MCP_HOME).

Usage:
  ghidra-mcp setup check [--json] [--offline]   read-only checklist and the exact plan
  ghidra-mcp setup install --yes                execute that plan
  ghidra-mcp setup status                       show the saved configuration

Rules this module follows:
  * `check` and `install` without --yes never write anything and never download a file. They
    only query metadata (GitHub API, Adoptium API, a small raw text file); --offline skips even that.
  * Nothing is installed without a checksum. SHA-256 values are read from the publishers at run
    time (GitHub asset `digest` or SHA256SUMS.txt, Adoptium `checksum`); none is hard-coded. If no
    checksum is available the plan is blocked. Note that a checksum served next to the file
    protects against corruption and tampering in transit, not against a compromised publisher.
  * Java requirements are read from `Ghidra/application.properties` (`application.java.min` and
    `application.java.max`), from the installation, or from the same file at the release tag on
    GitHub for a version that is not installed yet.
  * Every step downloads into a temporary directory inside the data directory, verifies the
    SHA-256, extracts safely (no absolute or `..` paths, no links), and moves the result into
    place atomically. The first error stops the run and removes the partial files.

Exit codes: 0 ok, 1 error, 3 `install` without --yes (plan shown, nothing done), 4 the plan is
blocked (for example no checksum available or no suitable Ghidra).

Not verifiable here (checked only when the server starts): that the installed PyGhidra and JPype
versions support the chosen JDK. `check` reports the installed versions; Ghidra's own
`application.java.max` is the only upper bound this tool can read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, TextIO

from ghidra_mcp import __version__
from ghidra_mcp.paths import dotted_element, dotted_message
from ghidra_mcp.setup_net import Net, NetError, UrllibNet

GHIDRA_REPO = "NationalSecurityAgency/ghidra"
FORK_REPO = "ExtReMLapin/GhidraMCP"
API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
ADOPTIUM = "https://api.adoptium.net"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NEEDS_CONSENT = 3
EXIT_BLOCKED = 4

EXTENSION_ZIP_RE = re.compile(
    r"ghidra_(?P<version>\d+(?:\.\d+)*)_[A-Za-z]+_(?P<date>\d{8})_GhidraMCP\.zip"
)
EXTENSION_JAR_MEMBER = "GhidraMCP/lib/GhidraMCP.jar"
SHA256_RE = re.compile(r"[0-9a-f]{64}")

MAX_GHIDRA_BYTES = 8 << 30
MAX_JDK_BYTES = 3 << 30
MAX_EXTENSION_BYTES = 256 << 20
DISK_MARGIN = 100 << 20
EXTRACTED_FACTOR = 2  # extracted size estimated as 2x the archive; the archive is kept meanwhile


class SetupError(Exception):
    """A short, actionable error shown to the user without a traceback."""


class ConfigError(SetupError):
    pass


class UnsafeArchive(SetupError):
    pass


# ---- data directory and config file ---------------------------------------------------------


def data_dir_for(env: Mapping[str, str], home: Path) -> Path:
    override = env.get("GHIDRA_MCP_HOME")
    return Path(override).expanduser() if override else home / ".ghidra-mcp"


def default_config_path(env: Mapping[str, str] | None = None) -> Path:
    return data_dir_for(os.environ if env is None else env, Path.home()) / "config.json"


_STRING_KEYS = ("ghidra_install_dir", "java_home", "extension_jar", "projects_root", "installed_at")


def load_config(path: Path) -> dict[str, Any]:
    hint = "Run: ghidra-mcp setup check"
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {path}. {hint}") from None
    except OSError as e:
        raise ConfigError(f"cannot read config file {path}: {e.strerror or e}. {hint}") from e
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ConfigError(f"config file {path} is not valid JSON ({e}). {hint}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"config file {path} must contain a JSON object. {hint}")
    for key in _STRING_KEYS:
        if data.get(key) is not None and not isinstance(data[key], str):
            raise ConfigError(f"config file {path}: '{key}' must be a string. {hint}")
    roots = data.get("open_roots", [])
    if not isinstance(roots, list) or not all(isinstance(r, str) for r in roots):
        raise ConfigError(f"config file {path}: 'open_roots' must be a list of strings. {hint}")
    return data


def load_cli_config(config_arg: str | None, env: Mapping[str, str] | None = None) -> dict | None:
    """Config for the server. An explicit --config must exist; the default file is optional."""
    env = os.environ if env is None else env
    if config_arg is not None:  # "" means --config given without a value: the default path
        return load_config(Path(config_arg).expanduser() if config_arg else default_config_path(env))
    path = default_config_path(env)
    if not path.exists():
        return None
    return load_config(path)


# ---- versions, properties, requirements -------------------------------------------------------


def version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", re.split(r"[-+]", version)[0]))


def java_major(version: str | None) -> int | None:
    if not version:
        return None
    numbers = re.findall(r"\d+", version)
    if not numbers:
        return None
    if numbers[0] == "1" and len(numbers) > 1:  # 1.8.0_292 -> 8
        return int(numbers[1])
    return int(numbers[0])


def parse_properties(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!":
            continue
        key, sep, value = line.partition("=")
        if sep:
            props[key.strip()] = value.strip()
    return props


def parse_release_file(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip().strip('"')
    return values


@dataclass(frozen=True)
class JavaRequirement:
    min: int | None = None
    max: int | None = None

    @classmethod
    def from_properties(cls, props: Mapping[str, str]) -> JavaRequirement:
        def number(key: str) -> int | None:
            m = re.match(r"\d+", props.get(key, "").strip())
            return int(m.group()) if m else None

        return cls(number("application.java.min"), number("application.java.max"))

    def accepts(self, major: int | None) -> bool:
        if major is None:
            return False
        return (self.min is None or major >= self.min) and (self.max is None or major <= self.max)

    def describe(self) -> str:
        if self.min is None and self.max is None:
            return "any Java version"
        parts = []
        if self.min is not None:
            parts.append(f">= {self.min}")
        if self.max is not None:
            parts.append(f"<= {self.max}")
        return "Java " + ", ".join(parts)


def fmt_size(n: int | None) -> str:
    if n is None:
        return "unknown size"
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


# ---- local inspection -------------------------------------------------------------------------


@dataclass
class GhidraInstall:
    path: Path
    version: str
    requirement: JavaRequirement


def read_ghidra_install(path: Path) -> GhidraInstall | None:
    props_file = Path(path) / "Ghidra" / "application.properties"
    try:
        props = parse_properties(props_file.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
    version = props.get("application.version")
    if not version:
        return None
    return GhidraInstall(Path(path), version, JavaRequirement.from_properties(props))


@dataclass
class JdkInstall:
    path: Path
    version: str | None
    major: int | None
    vendor: str | None
    has_javac: bool


def _has_exe(directory: Path, name: str) -> bool:
    return any((directory / f"{name}{ext}").is_file() for ext in (".exe", ""))


def jdk_home_of(path: Path) -> Path:
    """The directory holding bin/ and release (macOS bundles keep it in Contents/Home)."""
    bundle = Path(path) / "Contents" / "Home"
    return bundle if bundle.is_dir() else Path(path)


def inspect_jdk(path: Path) -> JdkInstall | None:
    home = jdk_home_of(path)
    if not _has_exe(home / "bin", "java"):
        return None
    version = vendor = None
    try:
        values = parse_release_file((home / "release").read_text(encoding="utf-8", errors="replace"))
        version = values.get("JAVA_VERSION") or None
        vendor = values.get("IMPLEMENTOR") or None
    except OSError:
        pass
    return JdkInstall(home, version, java_major(version), vendor, _has_exe(home / "bin", "javac"))


def choose_jdk(jdks: Sequence[JdkInstall], requirement: JavaRequirement) -> JdkInstall | None:
    """The JDK closest to the minimum Ghidra accepts: that is the version Ghidra is built and
    tested with, and the least likely to meet a PyGhidra/JPype limit."""
    fitting = [j for j in jdks if j.has_javac and requirement.accepts(j.major)]
    if not fitting:
        return None
    base = requirement.min or 0
    return min(
        fitting,
        key=lambda j: (j.major - base, tuple(-n for n in version_tuple(j.version or "0"))),
    )


def _default_disk_free(path: Path) -> int:
    probe = Path(path)
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return shutil.disk_usage(probe).free


def _dist_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


@dataclass
class Context:
    net: Net
    env: Mapping[str, str]
    home: Path
    system: str  # "windows" | "linux" | "mac"
    arch: str  # "x64" | "aarch64"
    data_dir: Path
    ghidra_parents: list[Path]
    jdk_parents: list[Path]
    out: TextIO = field(default_factory=lambda: sys.stdout)
    which: Callable[[str], str | None] = shutil.which
    disk_free: Callable[[Path], int] = _default_disk_free
    dist_version: Callable[[str], str | None] = _dist_version
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    python: str = field(default_factory=lambda: platform.python_version())

    def say(self, text: str = "") -> None:
        print(text, file=self.out)

    @property
    def config_path(self) -> Path:
        return self.data_dir / "config.json"

    def local_extension(self, ghidra_version: str) -> Path:
        return self.data_dir / "extension" / ghidra_version / "GhidraMCP.jar"


def make_context(
    net: Net | None = None, env: Mapping[str, str] | None = None, home: Path | None = None
) -> Context:
    env = dict(os.environ) if env is None else env
    home = Path.home() if home is None else home
    system = {"Windows": "windows", "Darwin": "mac"}.get(platform.system(), "linux")
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x64"
    data_dir = data_dir_for(env, home)
    ghidra_parents = [home]
    jdk_parents = [home / "ghidra", home / ".jdks", home / ".sdkman" / "candidates" / "java"]
    if system == "windows":
        program_files = Path(env.get("ProgramFiles", "C:/Program Files"))
        ghidra_parents += [Path(env.get("SystemDrive", "C:") + "/"), program_files]
        jdk_parents += [
            program_files / vendor
            for vendor in (
                "Eclipse Adoptium", "Eclipse Foundation", "Microsoft", "Java", "Zulu",
                "Amazon Corretto", "Semeru", "BellSoft",
            )
        ]
    elif system == "mac":
        ghidra_parents += [Path("/Applications"), Path("/opt"), Path("/usr/local")]
        jdk_parents += [Path("/Library/Java/JavaVirtualMachines")]
    else:
        ghidra_parents += [Path("/opt"), Path("/usr/local"), Path("/usr/share")]
        jdk_parents += [Path("/usr/lib/jvm")]
    jdk_parents.append(data_dir / "jdk")
    return Context(
        net=net or UrllibNet(), env=env, home=home, system=system, arch=arch,
        data_dir=data_dir, ghidra_parents=ghidra_parents, jdk_parents=jdk_parents,
    )


def _subdirs(path: Path) -> list[Path]:
    try:
        return sorted(p for p in path.iterdir() if p.is_dir())
    except OSError:
        return []


def find_ghidras(ctx: Context) -> list[GhidraInstall]:
    """Light scan: $GHIDRA_INSTALL_DIR, then ghidra* directories (and ghidra* directories inside
    them) below the usual parents, then what this tool downloaded. Newest version first."""
    candidates: list[Path] = []
    if ctx.env.get("GHIDRA_INSTALL_DIR"):
        candidates.append(Path(ctx.env["GHIDRA_INSTALL_DIR"]).expanduser())
    for parent in ctx.ghidra_parents:
        for child in _subdirs(parent):
            if child.name.lower().startswith("ghidra"):
                candidates.append(child)
                candidates += [c for c in _subdirs(child) if c.name.lower().startswith("ghidra")]
    candidates += _subdirs(ctx.data_dir / "ghidra")
    found: dict[str, GhidraInstall] = {}
    for candidate in candidates:
        install = read_ghidra_install(candidate)
        if install is not None:
            found.setdefault(os.path.normcase(str(candidate.resolve())), install)
    return sorted(found.values(), key=lambda g: version_tuple(g.version), reverse=True)


def find_jdks(ctx: Context) -> list[JdkInstall]:
    candidates: list[Path] = []
    if ctx.env.get("JAVA_HOME"):
        candidates.append(Path(ctx.env["JAVA_HOME"]).expanduser())
    for parent in ctx.jdk_parents:
        candidates += _subdirs(parent)
    found: dict[str, JdkInstall] = {}
    for candidate in candidates:
        jdk = inspect_jdk(candidate)
        if jdk is not None:
            found.setdefault(os.path.normcase(str(jdk.path.resolve())), jdk)
    return sorted(found.values(), key=lambda j: (j.major or 0, j.version or ""), reverse=True)


@dataclass
class Inventory:
    ghidras: list[GhidraInstall]
    jdks: list[JdkInstall]
    config: dict[str, Any] | None
    config_error: str | None


def inspect_local(ctx: Context) -> Inventory:
    config = error = None
    if ctx.config_path.exists():
        try:
            config = load_config(ctx.config_path)
        except SetupError as e:
            error = str(e)
    return Inventory(find_ghidras(ctx), find_jdks(ctx), config, error)


# ---- remote metadata --------------------------------------------------------------------------


@dataclass(frozen=True)
class Asset:
    name: str
    url: str
    size: int | None
    sha256: str | None  # None: no checksum published, the asset must not be installed


@dataclass
class GhidraRelease:
    version: str
    tag: str
    asset: Asset | None


@dataclass
class ForkRelease:
    tag: str
    assets: dict[str, Asset]  # Ghidra version -> extension zip


@dataclass
class Remote:
    latest_ghidra: GhidraRelease | None = None
    fork: ForkRelease | None = None
    errors: list[str] = field(default_factory=list)


def _digest(asset: Mapping[str, Any]) -> str | None:
    value = asset.get("digest")
    if isinstance(value, str) and value.lower().startswith("sha256:"):
        hexdigest = value[7:].strip().lower()
        if SHA256_RE.fullmatch(hexdigest):
            return hexdigest
    return None


def _size(asset: Mapping[str, Any]) -> int | None:
    size = asset.get("size")
    return size if isinstance(size, int) and size > 0 else None


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(.+?)\s*", line)
        if m:
            sums[m.group(2)] = m.group(1).lower()
    return sums


def fetch_ghidra_release(net: Net, version: str | None = None) -> GhidraRelease:
    """Ghidra's own release (latest, or the tag Ghidra_<version>_build)."""
    suffix = f"tags/Ghidra_{version}_build" if version else "latest"
    data = net.get_json(f"{API}/repos/{GHIDRA_REPO}/releases/{suffix}")
    tag = data.get("tag_name", "") if isinstance(data, dict) else ""
    m = re.fullmatch(r"Ghidra_(.+)_build", tag)
    if not m:
        raise NetError(f"unexpected Ghidra release answer (tag {tag!r})")
    asset = None
    for item in data.get("assets", []):
        name = item.get("name", "")
        if "_PUBLIC_" in name and name.endswith(".zip"):
            asset = Asset(name, item.get("browser_download_url", ""), _size(item), _digest(item))
            break
    return GhidraRelease(m.group(1), tag, asset)


def fetch_ghidra_requirement(net: Net, version: str) -> JavaRequirement:
    """Java requirement of a Ghidra that is not installed: the small properties file at the tag."""
    text = net.get_text(f"{RAW}/{GHIDRA_REPO}/Ghidra_{version}_build/Ghidra/application.properties")
    props = parse_properties(text)
    if "application.java.min" not in props and "application.version" not in props:
        raise NetError(f"Ghidra {version}: application.properties looks wrong")
    return JavaRequirement.from_properties(props)


def fetch_fork_release(net: Net) -> ForkRelease:
    """The fork's latest release: one extension zip per Ghidra version."""
    data = net.get_json(f"{API}/repos/{FORK_REPO}/releases/latest")
    if not isinstance(data, dict) or not data.get("tag_name"):
        raise NetError("unexpected answer for the fork's latest release")
    items = data.get("assets", [])
    sums_item = next((a for a in items if a.get("name") == "SHA256SUMS.txt"), None)
    sums: dict[str, str] | None = None
    assets: dict[str, tuple[str, Asset]] = {}
    for item in items:
        m = EXTENSION_ZIP_RE.fullmatch(item.get("name", ""))
        if not m:
            continue
        sha = _digest(item)
        if sha is None and sums_item is not None:
            if sums is None:
                try:
                    sums = parse_sha256sums(net.get_text(sums_item.get("browser_download_url", "")))
                except NetError:
                    sums = {}  # no checksum -> the plan refuses this asset
            sha = sums.get(item["name"])
        asset = Asset(item["name"], item.get("browser_download_url", ""), _size(item), sha)
        current = assets.get(m.group("version"))
        if current is None or m.group("date") > current[0]:
            assets[m.group("version")] = (m.group("date"), asset)
    return ForkRelease(data["tag_name"], {v: a for v, (_, a) in assets.items()})


def fetch_temurin(net: Net, feature: int, system: str, arch: str) -> tuple[Asset, str]:
    """Latest Temurin JDK for `feature`: (asset with checksum, release name)."""
    url = (
        f"{ADOPTIUM}/v3/assets/latest/{feature}/hotspot"
        f"?architecture={arch}&image_type=jdk&os={system}&vendor=eclipse"
    )
    data = net.get_json(url)
    for entry in data if isinstance(data, list) else []:
        binary = entry.get("binary") or {}
        package = binary.get("package") or {}
        if (
            binary.get("image_type") == "jdk"
            and binary.get("os") == system
            and binary.get("architecture") == arch
            and package.get("link")
        ):
            checksum = str(package.get("checksum") or "").lower()
            sha = checksum if SHA256_RE.fullmatch(checksum) else None
            size = package.get("size")
            asset = Asset(
                package.get("name", "jdk"), package["link"],
                size if isinstance(size, int) and size > 0 else None, sha,
            )
            return asset, str(entry.get("release_name") or f"jdk-{feature}")
    raise NetError(f"Adoptium publishes no Temurin JDK {feature} for {system}/{arch}")


def gather_remote(ctx: Context) -> Remote:
    remote = Remote()
    try:
        remote.latest_ghidra = fetch_ghidra_release(ctx.net)
    except NetError as e:
        remote.errors.append(f"latest Ghidra release: {e}")
    try:
        remote.fork = fetch_fork_release(ctx.net)
    except NetError as e:
        remote.errors.append(f"fork releases: {e}")
    return remote


# ---- plan -------------------------------------------------------------------------------------


@dataclass
class Step:
    kind: str  # ghidra | jdk | extension | projects | config
    title: str
    dest: Path
    url: str | None = None
    size: int | None = None
    asset: Asset | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "title": self.title, "url": self.url, "size": self.size,
            "destination": str(self.dest),
        }


@dataclass
class PlanOptions:
    ghidra_version: str | None = None
    ghidra_dir: Path | None = None
    jdk_dir: Path | None = None
    no_ghidra_download: bool = False
    projects_root: Path | None = None


@dataclass
class Plan:
    data_dir: Path
    steps: list[Step] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ghidra_dir: Path | None = None
    ghidra_version: str | None = None
    requirement: JavaRequirement | None = None
    jdk_dir: Path | None = None
    jdk_version: str | None = None
    extension_jar: Path | None = None
    extension_release: str | None = None
    projects_root: Path | None = None
    config: dict[str, Any] | None = None
    required_bytes: int = 0
    free_bytes: int = 0

    @property
    def blocked(self) -> bool:
        return bool(self.problems)

    @property
    def downloads(self) -> list[Step]:
        return [s for s in self.steps if s.url]

    def to_dict(self) -> dict[str, Any]:
        return {
            "steps": [s.to_dict() for s in self.steps],
            "problems": list(self.problems),
            "notes": list(self.notes),
            "ghidra_install_dir": str(self.ghidra_dir) if self.ghidra_dir else None,
            "ghidra_version": self.ghidra_version,
            "java_requirement": self.requirement.describe() if self.requirement else None,
            "java_home": str(self.jdk_dir) if self.jdk_dir else None,
            "extension_jar": str(self.extension_jar) if self.extension_jar else None,
            "projects_root": str(self.projects_root) if self.projects_root else None,
            "required_bytes": self.required_bytes,
            "free_bytes": self.free_bytes,
        }


def _checksum_problem(asset: Asset) -> str:
    return (
        f"no SHA-256 checksum is published for {asset.name}; refusing to install without "
        "verification"
    )


def make_plan(ctx: Context, inv: Inventory, remote: Remote, opts: PlanOptions) -> Plan:
    plan = Plan(data_dir=ctx.data_dir)
    supported = remote.fork.assets if remote.fork else {}
    existing = inv.config or {}

    # -- Ghidra ------------------------------------------------------------------------------
    install: GhidraInstall | None = None
    download_version: str | None = None
    if opts.ghidra_dir is not None:
        install = read_ghidra_install(opts.ghidra_dir.expanduser())
        if install is None:
            plan.problems.append(f"--ghidra-dir {opts.ghidra_dir} is not a Ghidra installation "
                                 "(Ghidra/application.properties not found)")
        elif opts.ghidra_version and install.version != opts.ghidra_version:
            plan.problems.append(
                f"--ghidra-dir is Ghidra {install.version}, not {opts.ghidra_version}"
            )
            install = None
    else:
        pool = [g for g in inv.ghidras if not opts.ghidra_version or g.version == opts.ghidra_version]
        usable = [
            g for g in pool if ctx.local_extension(g.version).is_file() or g.version in supported
        ]
        if usable:
            install = max(usable, key=lambda g: version_tuple(g.version))
        elif opts.no_ghidra_download:
            have = ", ".join(g.version for g in inv.ghidras) or "none"
            plan.problems.append(
                "no installed Ghidra has an extension available "
                f"(installed: {have}; the fork publishes: {', '.join(sorted(supported)) or 'unknown'})"
                " and --no-ghidra-download is set"
            )
        elif not supported:
            have = ", ".join(g.version for g in pool) or "none"
            plan.problems.append(
                f"no extension jar is stored locally for the installed Ghidra ({have}) and the "
                "fork's releases are unknown (network needed; see the errors above)"
            )
        else:
            download_version = opts.ghidra_version or max(supported, key=version_tuple)
            if download_version not in supported:
                plan.problems.append(
                    f"the fork publishes no extension for Ghidra {download_version} "
                    f"(available: {', '.join(sorted(supported, key=version_tuple))})"
                )
                download_version = None

    ghidra_version = install.version if install else download_version
    requirement = install.requirement if install else None
    if install is None and download_version is None and opts.ghidra_dir is None:
        # Blocked: still show what the best installed Ghidra would need, for the report.
        shown = [g for g in inv.ghidras if not opts.ghidra_version or g.version == opts.ghidra_version]
        if shown:
            best = max(shown, key=lambda g: version_tuple(g.version))
            ghidra_version, requirement = best.version, best.requirement
    if install is not None:
        plan.ghidra_dir = install.path
    elif download_version is not None:
        try:
            release = fetch_ghidra_release(ctx.net, download_version)
            requirement = fetch_ghidra_requirement(ctx.net, download_version)
        except NetError as e:
            plan.problems.append(f"Ghidra {download_version}: {e}")
        else:
            if release.asset is None or not release.asset.url:
                plan.problems.append(f"Ghidra {download_version}: no PUBLIC zip in its release")
            elif release.asset.sha256 is None:
                plan.problems.append(_checksum_problem(release.asset))
            else:
                dest = ctx.data_dir / "ghidra" / f"ghidra_{download_version}_PUBLIC"
                plan.ghidra_dir = dest
                plan.steps.append(Step(
                    "ghidra", f"Download and unpack Ghidra {download_version}", dest,
                    release.asset.url, release.asset.size, release.asset,
                    {"version": download_version},
                ))
    plan.ghidra_version = ghidra_version
    plan.requirement = requirement

    # -- JDK ---------------------------------------------------------------------------------
    if requirement is not None and not plan.blocked:
        _plan_jdk(ctx, inv, opts, plan, requirement)

    # -- extension ---------------------------------------------------------------------------
    if ghidra_version is not None and not plan.blocked:
        jar = ctx.local_extension(ghidra_version)
        plan.extension_jar = jar
        recorded = (existing.get("versions") or {}).get("extension_release")
        asset = supported.get(ghidra_version)
        plan.extension_release = recorded
        if remote.fork is not None and asset is not None:
            plan.extension_release = remote.fork.tag
            stale = jar.is_file() and existing.get("extension_jar") == str(jar) and (
                recorded != remote.fork.tag
            )
            if not jar.is_file() or stale:
                if asset.sha256 is None:
                    plan.problems.append(_checksum_problem(asset))
                else:
                    verb = "Update" if stale else "Download"
                    plan.steps.append(Step(
                        "extension",
                        f"{verb} the GhidraMCP extension for Ghidra {ghidra_version} "
                        f"(release {remote.fork.tag})",
                        jar, asset.url, asset.size, asset,
                    ))
        elif not jar.is_file():
            plan.problems.append(f"no GhidraMCP extension available for Ghidra {ghidra_version}")

    # -- projects, config ------------------------------------------------------------------------
    if not plan.blocked:
        root = opts.projects_root
        if root is None and existing.get("projects_root"):
            kept = Path(existing["projects_root"]).expanduser()
            if dotted_element(kept) is None:
                root = kept
            else:
                # written by an older version: open_binary could never work with it
                plan.notes.append(
                    f"The projects_root of the current configuration ({kept}) is replaced: "
                    f"Ghidra does not allow a folder starting with a dot ({dotted_element(kept)}) "
                    f"in a project path.")
        if root is None:
            shared = ctx.home / "ghidra" / "projects"
            # not under ~/.ghidra-mcp: the leading dot would make Ghidra refuse every project
            root = shared if shared.is_dir() else ctx.home / "ghidra-mcp" / "projects"
        root = root.expanduser()
        if dotted_element(root) is not None:
            plan.problems.append(dotted_message(root))
        plan.projects_root = root
        if not root.is_dir():
            plan.steps.append(Step("projects", "Create the projects directory", root))
        new_config = {
            "ghidra_install_dir": str(plan.ghidra_dir),
            "java_home": str(plan.jdk_dir),
            "extension_jar": str(plan.extension_jar),
            "projects_root": str(root),
            "open_roots": list(existing.get("open_roots") or []),
            "installed_at": existing.get("installed_at"),
            "versions": {
                "ghidra": ghidra_version,
                "java": plan.jdk_version,
                "extension_release": plan.extension_release,
                "ghidra_mcp": __version__,
            },
        }
        merged = {**existing, **new_config}
        plan.config = merged
        unchanged = inv.config is not None and all(
            merged.get(k) == existing.get(k) for k in merged if k != "installed_at"
        )
        if not unchanged:
            plan.steps.append(Step("config", "Write the configuration file", ctx.config_path))

    # -- disk space --------------------------------------------------------------------------
    downloads = plan.downloads
    if downloads:
        plan.required_bytes = DISK_MARGIN + sum(
            (s.size or 0) * (1 + EXTRACTED_FACTOR) for s in downloads
        )
        plan.free_bytes = ctx.disk_free(ctx.data_dir)
        if plan.free_bytes < plan.required_bytes:
            plan.problems.append(
                f"not enough free disk space for {ctx.data_dir}: "
                f"{fmt_size(plan.free_bytes)} free, about {fmt_size(plan.required_bytes)} needed"
            )
    else:
        plan.free_bytes = ctx.disk_free(ctx.data_dir)
    return plan


def _plan_jdk(
    ctx: Context, inv: Inventory, opts: PlanOptions, plan: Plan, requirement: JavaRequirement
) -> None:
    if opts.jdk_dir is not None:
        jdk = inspect_jdk(opts.jdk_dir.expanduser())
        if jdk is None or not jdk.has_javac:
            plan.problems.append(f"--jdk-dir {opts.jdk_dir} is not a JDK (bin/java and bin/javac)")
        elif not requirement.accepts(jdk.major):
            plan.problems.append(
                f"--jdk-dir is Java {jdk.version}, but Ghidra {plan.ghidra_version} needs "
                f"{requirement.describe()}"
            )
        else:
            plan.jdk_dir, plan.jdk_version = jdk.path, jdk.version
        return
    jdk = choose_jdk(inv.jdks, requirement)
    if jdk is not None:
        plan.jdk_dir, plan.jdk_version = jdk.path, jdk.version
        return
    feature = requirement.min
    if feature is None:
        plan.problems.append("cannot tell which Java version Ghidra needs")
        return
    try:
        asset, release_name = fetch_temurin(ctx.net, feature, ctx.system, ctx.arch)
    except NetError as e:
        plan.problems.append(f"no suitable JDK installed ({requirement.describe()}) and {e}")
        return
    if asset.sha256 is None:
        plan.problems.append(_checksum_problem(asset))
        return
    dest = ctx.data_dir / "jdk" / release_name
    plan.jdk_dir = dest
    plan.jdk_version = release_name.removeprefix("jdk-")
    plan.steps.append(Step(
        "jdk", f"Download and unpack Temurin JDK {feature} ({release_name})", dest,
        asset.url, asset.size, asset, {"feature": feature},
    ))


# ---- safe extraction --------------------------------------------------------------------------


def _check_member_name(name: str) -> None:
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    if (
        not normalized
        or "\x00" in normalized
        or normalized.startswith("/")
        or ":" in normalized
        or ".." in parts
    ):
        raise UnsafeArchive(f"unsafe path in archive: {name!r}")


def _inside(base: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def safe_extract_zip(zf: zipfile.ZipFile, dest: Path, max_bytes: int) -> None:
    infos = zf.infolist()
    total = 0
    for info in infos:
        _check_member_name(info.filename)
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise UnsafeArchive(f"links are not allowed in archives: {info.filename!r}")
        total += info.file_size
    if total > max_bytes:
        raise UnsafeArchive(f"archive expands to {fmt_size(total)}, more than the allowed limit")
    dest.mkdir(parents=True, exist_ok=True)
    written = 0
    for info in infos:
        target = dest / info.filename.replace("\\", "/")
        if not _inside(dest, target):
            raise UnsafeArchive(f"unsafe path in archive: {info.filename!r}")
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as out:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise UnsafeArchive("archive expands beyond the allowed limit")
                out.write(chunk)
        mode = (info.external_attr >> 16) & 0o777
        if mode & 0o111 and os.name != "nt":  # keep launch scripts executable
            target.chmod(mode | 0o600)


def safe_extract_tar(tf: tarfile.TarFile, dest: Path, max_bytes: int) -> None:
    members = tf.getmembers()
    total = 0
    dest.mkdir(parents=True, exist_ok=True)
    for member in members:
        _check_member_name(member.name)
        if member.isdev() or member.isfifo():
            raise UnsafeArchive(f"special files are not allowed: {member.name!r}")
        if member.issym() or member.islnk():
            link = member.linkname.replace("\\", "/")
            base = (dest / member.name).parent if member.issym() else dest
            if link.startswith("/") or ":" in link or not _inside(dest, base / link):
                raise UnsafeArchive(f"unsafe link in archive: {member.name!r} -> {member.linkname!r}")
        total += max(member.size, 0)
    if total > max_bytes:
        raise UnsafeArchive(f"archive expands to {fmt_size(total)}, more than the allowed limit")
    if hasattr(tarfile, "data_filter"):
        tf.extractall(dest, members=members, filter="data")
    else:  # older Pythons: the checks above are the protection
        tf.extractall(dest, members=members)


def extract_archive(archive: Path, dest: Path, max_bytes: int) -> None:
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            safe_extract_zip(zf, dest, max_bytes)
    elif archive.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive, "r:gz") as tf:
            safe_extract_tar(tf, dest, max_bytes)
    else:
        raise SetupError(f"unsupported archive type: {archive.name}")


# ---- execution --------------------------------------------------------------------------------


def _move_dir(src: Path, dest: Path) -> None:
    """Atomic rename on the same volume. Retries briefly: antivirus scanners often hold freshly
    extracted files for a moment on Windows."""
    for attempt in range(5):
        try:
            os.replace(src, dest)
            return
        except PermissionError:
            if attempt == 4:
                raise SetupError(
                    f"cannot move {src.name} to {dest}: permission denied "
                    "(antivirus or a running program is using it)"
                ) from None
            time.sleep(0.5)


def _single_root(extracted: Path) -> Path:
    entries = list(extracted.iterdir())
    dirs = [e for e in entries if e.is_dir()]
    if len(entries) != 1 or len(dirs) != 1:
        raise SetupError("the archive does not contain exactly one top-level directory")
    return dirs[0]


def _progress(ctx: Context, label: str) -> Callable[[int, int | None], None]:
    state = {"next": 0}

    def report(done: int, total: int | None) -> None:
        if not total:
            return
        percent = done * 100 // total
        if percent >= state["next"]:
            ctx.say(f"      {label}: {percent}% ({fmt_size(done)} of {fmt_size(total)})")
            state["next"] = (percent // 10 + 1) * 10

    return report


def _fetch_verified(ctx: Context, step: Step, tmp: Path) -> Path:
    asset = step.asset
    if asset is None or not asset.sha256:
        raise SetupError(f"no SHA-256 checksum available for {step.title}; refusing")
    target = tmp / asset.name
    try:
        actual = ctx.net.download(asset.url, target, asset.size, _progress(ctx, asset.name))
    except NetError as e:
        target.unlink(missing_ok=True)
        raise SetupError(f"download failed: {e}") from e
    if actual.lower() != asset.sha256.lower():
        target.unlink(missing_ok=True)
        raise SetupError(
            f"SHA-256 mismatch for {asset.name}: expected {asset.sha256[:16]}..., "
            f"got {actual[:16]}... The file was discarded"
        )
    ctx.say("      SHA-256 verified")
    return target


def _install_ghidra(ctx: Context, plan: Plan, step: Step, tmp: Path) -> None:
    archive = _fetch_verified(ctx, step, tmp)
    extracted = tmp / "ghidra-extract"
    extract_archive(archive, extracted, MAX_GHIDRA_BYTES)
    archive.unlink()
    root = _single_root(extracted)
    install = read_ghidra_install(root)
    if install is None or install.version != step.detail["version"]:
        raise SetupError(
            f"the archive is not Ghidra {step.detail['version']} "
            f"(found {install.version if install else 'no application.properties'})"
        )
    if step.dest.exists():
        raise SetupError(f"{step.dest} already exists; remove it or pass --ghidra-dir")
    step.dest.parent.mkdir(parents=True, exist_ok=True)
    _move_dir(root, step.dest)


def _install_jdk(ctx: Context, plan: Plan, step: Step, tmp: Path) -> None:
    archive = _fetch_verified(ctx, step, tmp)
    extracted = tmp / "jdk-extract"
    extract_archive(archive, extracted, MAX_JDK_BYTES)
    archive.unlink()
    root = _single_root(extracted)
    jdk = inspect_jdk(root)
    requirement = plan.requirement or JavaRequirement()
    if jdk is None or not jdk.has_javac or not requirement.accepts(jdk.major):
        raise SetupError(
            f"the downloaded archive is not a JDK Ghidra accepts ({requirement.describe()})"
        )
    if step.dest.exists():
        raise SetupError(f"{step.dest} already exists; remove it or pass --jdk-dir")
    step.dest.parent.mkdir(parents=True, exist_ok=True)
    _move_dir(root, step.dest)


def _install_extension(ctx: Context, plan: Plan, step: Step, tmp: Path) -> None:
    archive = _fetch_verified(ctx, step, tmp)
    extracted = tmp / "extension-extract"
    extract_archive(archive, extracted, MAX_EXTENSION_BYTES)
    jar = extracted / EXTENSION_JAR_MEMBER
    if not jar.is_file() or not zipfile.is_zipfile(jar):
        raise SetupError(f"{EXTENSION_JAR_MEMBER} is missing or not a jar in {archive.name}")
    step.dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(jar, step.dest)
    except PermissionError:
        raise SetupError(
            f"cannot replace {step.dest}: it is in use. Stop running ghidra-mcp servers first"
        ) from None


def _install_projects(ctx: Context, plan: Plan, step: Step, tmp: Path) -> None:
    step.dest.mkdir(parents=True, exist_ok=True)


def _write_config(ctx: Context, plan: Plan, step: Step, tmp: Path) -> None:
    config = dict(plan.config or {})
    config["java_home"] = str(jdk_home_of(Path(config["java_home"])))
    jdk = inspect_jdk(Path(config["java_home"]))
    if jdk is not None and jdk.version:  # the real version, read from the JDK's release file
        config["versions"] = {**config.get("versions", {}), "java": jdk.version}
    config["installed_at"] = ctx.now().replace(microsecond=0).isoformat()
    staged = tmp / "config.json"
    staged.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    os.replace(staged, step.dest)


_HANDLERS = {
    "ghidra": _install_ghidra,
    "jdk": _install_jdk,
    "extension": _install_extension,
    "projects": _install_projects,
    "config": _write_config,
}


def execute_plan(ctx: Context, plan: Plan) -> None:
    created = not ctx.data_dir.exists()
    ctx.data_dir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=".tmp-", dir=ctx.data_dir))
    try:
        for index, step in enumerate(plan.steps, 1):
            ctx.say(f"[{index}/{len(plan.steps)}] {step.title}")
            try:
                _HANDLERS[step.kind](ctx, plan, step, tmp)
            except SetupError:
                raise
            except OSError as e:
                raise SetupError(f"{step.title}: {e.strerror or e} ({e.filename or step.dest})") from e
            except (zipfile.BadZipFile, tarfile.TarError) as e:
                raise SetupError(f"{step.title}: corrupt archive ({e})") from e
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        if created:
            try:
                ctx.data_dir.rmdir()  # only succeeds if empty
            except OSError:
                pass
        raise
    shutil.rmtree(tmp, ignore_errors=True)


# ---- report -----------------------------------------------------------------------------------

_TAGS = {"ok": "[ok]", "warn": "[!!]", "fail": "[xx]", "info": "[--]", "todo": "[>>]"}


@dataclass
class Item:
    status: str  # ok | warn | fail | info | todo
    key: str
    label: str
    detail: str
    extra: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "key": self.key, "label": self.label,
                "detail": self.detail, "lines": list(self.extra)}


def build_report(
    ctx: Context, inv: Inventory, remote: Remote, plan: Plan, offline: bool
) -> list[Item]:
    items: list[Item] = []
    add = lambda *a, **k: items.append(Item(*a, **k))  # noqa: E731

    add("info", "system", "System", f"{platform.system()} {platform.machine()}, Python {ctx.python}")
    need = f", about {fmt_size(plan.required_bytes)} needed" if plan.required_bytes else ", nothing to download"
    enough = plan.free_bytes >= plan.required_bytes
    add("ok" if enough else "fail", "disk", "Disk",
        f"{fmt_size(plan.free_bytes)} free at {ctx.data_dir}{need}")
    uv = ctx.which("uv")
    add("ok" if uv else "warn", "uv", "uv", uv or "not found (only needed to run with uvx/uv run)")
    pyghidra, jpype = ctx.dist_version("pyghidra"), ctx.dist_version("jpype1")
    if pyghidra:
        add("info", "pyghidra", "PyGhidra",
            f"{pyghidra}, JPype {jpype or '?'} (compatibility with the chosen JDK is not "
            "verifiable here; it is checked when the server starts)")
    else:
        add("warn", "pyghidra", "PyGhidra",
            "not installed in this environment (install the 'headless' extra: "
            "uv run --extra headless ...)")

    if offline:
        add("info", "network", "Network", "skipped (--offline): nothing is known about releases")
    for error in remote.errors:
        add("warn", "network", "Network", error)

    # Ghidra installs
    if not inv.ghidras:
        add("warn", "ghidra", "Ghidra", "no installation found (GHIDRA_INSTALL_DIR, ~/ghidra*, "
            "C:\\ghidra*, C:\\Program Files\\ghidra*)")
    for g in inv.ghidras:
        ext = ctx.local_extension(g.version).is_file() or (g.path / "Ghidra" / "Extensions" / "GhidraMCP").is_dir()
        chosen = plan.ghidra_dir is not None and os.path.normcase(str(g.path)) == os.path.normcase(str(plan.ghidra_dir))
        add("ok" if chosen else "info", "ghidra", "Ghidra",
            f"{g.version}  {g.path}  ({g.requirement.describe()})"
            f"{'  <- selected' if chosen else ''}{'  extension present' if ext else ''}")

    # releases
    if remote.latest_ghidra is not None:
        latest = remote.latest_ghidra
        size = f", {fmt_size(latest.asset.size)}" if latest.asset else ""
        add("info", "latest_ghidra", "Latest Ghidra", f"{latest.version}{size}")
    if remote.fork is not None:
        versions = ", ".join(sorted(remote.fork.assets, key=version_tuple)) or "none"
        add("ok" if remote.fork.assets else "warn", "fork", "Fork extensions",
            f"release {remote.fork.tag} publishes Ghidra: {versions}")
        latest = remote.latest_ghidra
        if latest is not None and latest.version not in remote.fork.assets:
            add("warn", "fork_latest", "Fork extensions",
                f"no extension for the latest Ghidra {latest.version} yet")

    # JDKs
    requirement = plan.requirement
    if requirement is not None:
        add("info", "java_requirement", "Java needed",
            f"Ghidra {plan.ghidra_version} needs {requirement.describe()}")
    if not inv.jdks:
        add("warn", "jdk", "JDK", "none found")
    for j in inv.jdks:
        fits = requirement.accepts(j.major) if requirement else None
        chosen = plan.jdk_dir is not None and os.path.normcase(str(j.path)) == os.path.normcase(str(plan.jdk_dir))
        if not j.has_javac:
            state, status = "not a JDK (no javac)", "info"
        elif j.major is None:
            state, status = "version unknown", "info"
        elif fits is None:
            state, status = "", "info"
        else:
            state, status = ("fits" if fits else "does not fit"), ("ok" if chosen else "info")
        add(status, "jdk", "JDK",
            f"{j.version or '?'} ({j.vendor or 'unknown vendor'})  {j.path}  {state}"
            f"{'  <- selected' if chosen else ''}")

    # extension, projects, config
    if plan.extension_jar is not None:
        present = plan.extension_jar.is_file()
        add("ok" if present else "todo", "extension", "Extension",
            f"{plan.extension_jar} ({'present' if present else 'missing'})")
    if plan.projects_root is not None:
        count = len(list(plan.projects_root.glob("*.gpr"))) if plan.projects_root.is_dir() else 0
        add("ok" if plan.projects_root.is_dir() else "todo", "projects", "Projects",
            f"{plan.projects_root} ({count} project(s))" if plan.projects_root.is_dir()
            else f"{plan.projects_root} (will be created)")
    if inv.config_error:
        add("warn", "config", "Config", inv.config_error)
    elif inv.config is not None:
        add("ok", "config", "Config", f"{ctx.config_path}")
    else:
        add("todo", "config", "Config", f"{ctx.config_path} (not written yet)")

    # plan
    if plan.steps:
        add("todo", "plan", "Would do", f"{len(plan.steps)} step(s), only after `install --yes`:",
            _plan_lines(plan))
    elif not plan.blocked:
        add("ok", "plan", "Would do", "nothing: everything needed is already in place")
    for note in plan.notes:
        add("warn", "note", "Note", note)
    for problem in plan.problems:
        add("fail", "problem", "Blocked", problem)
    return items


def _plan_lines(plan: Plan) -> list[str]:
    lines = []
    for index, step in enumerate(plan.steps, 1):
        lines.append(f"{index}. {step.title}")
        if step.url:
            lines.append(f"     from  {step.url}")
            lines.append(f"     size  {fmt_size(step.size)}   sha256 {step.asset.sha256 if step.asset else '?'}")
        lines.append(f"     to    {step.dest}")
    return lines


def render_items(items: list[Item]) -> str:
    lines = []
    for item in items:
        lines.append(f"{_TAGS[item.status]} {item.label:<16} {item.detail}")
        lines += [f"     {line}" for line in item.extra]
    return "\n".join(lines)


# ---- commands ---------------------------------------------------------------------------------


def _options(args: argparse.Namespace) -> PlanOptions:
    return PlanOptions(
        ghidra_version=args.ghidra_version,
        ghidra_dir=args.ghidra_dir,
        jdk_dir=args.jdk_dir,
        no_ghidra_download=args.no_ghidra_download,
        projects_root=args.projects_root,
    )


def _prepare(ctx: Context, args: argparse.Namespace, offline: bool) -> tuple[Inventory, Remote, Plan]:
    inv = inspect_local(ctx)
    remote = Remote() if offline else gather_remote(ctx)
    plan = make_plan(ctx, inv, remote, _options(args))
    return inv, remote, plan


def cmd_check(ctx: Context, args: argparse.Namespace) -> int:
    inv, remote, plan = _prepare(ctx, args, args.offline)
    items = build_report(ctx, inv, remote, plan, args.offline)
    if args.json:
        ready = not plan.steps and not plan.blocked
        ctx.say(json.dumps(
            {"ready": ready, "blocked": plan.blocked, "items": [i.to_dict() for i in items],
             "plan": plan.to_dict()}, indent=2))
    else:
        ctx.say("ghidra-mcp setup check (read-only: nothing is written or downloaded)")
        ctx.say()
        ctx.say(render_items(items))
        ctx.say()
        if plan.blocked:
            ctx.say("Result: blocked, see [xx] above.")
        elif plan.steps:
            ctx.say("Result: setup needed. Review the plan, then run: ghidra-mcp setup install --yes")
        else:
            ctx.say("Result: ready.")
    return EXIT_BLOCKED if plan.blocked else EXIT_OK


def cmd_install(ctx: Context, args: argparse.Namespace) -> int:
    _, _, plan = _prepare(ctx, args, offline=False)
    if plan.blocked:
        ctx.say("Setup is blocked, nothing was done:")
        for problem in plan.problems:
            ctx.say(f"  [xx] {problem}")
        return EXIT_BLOCKED
    for note in plan.notes:
        ctx.say(f"Note: {note}")
    if not plan.steps:
        ctx.say("Nothing to do: everything needed is already in place.")
        return EXIT_OK
    if not args.yes:
        ctx.say("Plan (nothing has been done):")
        ctx.say("\n".join(_plan_lines(plan)))
        ctx.say()
        ctx.say("Nothing was downloaded or written. Run again with --yes to execute this plan.")
        return EXIT_NEEDS_CONSENT
    try:
        execute_plan(ctx, plan)
    except SetupError as e:
        ctx.say(f"error: {e}")
        ctx.say("Stopped at the first error; partial files were removed. Completed earlier steps are kept.")
        return EXIT_ERROR
    ctx.say()
    ctx.say(f"Done. Configuration: {ctx.config_path}")
    ctx.say("Start the server with: ghidra-mcp --headless   (it reads that file by default)")
    return EXIT_OK


def cmd_status(ctx: Context, args: argparse.Namespace) -> int:
    try:
        config = load_config(ctx.config_path)
    except ConfigError as e:
        ctx.say(f"error: {e}")
        return EXIT_ERROR
    ctx.say(f"Config: {ctx.config_path}")
    problems = 0
    for key in ("ghidra_install_dir", "java_home", "extension_jar", "projects_root"):
        value = config.get(key)
        if not value:
            ctx.say(f"[xx] {key}: not set")
            problems += 1
            continue
        exists = Path(value).exists() or key == "projects_root"
        ctx.say(f"{'[ok]' if exists else '[xx]'} {key}: {value}{'' if exists else '  (missing)'}")
        problems += 0 if exists else 1
    ctx.say(f"open_roots: {config.get('open_roots') or '[]'}")
    ctx.say(f"installed_at: {config.get('installed_at')}")
    ctx.say(f"versions: {json.dumps(config.get('versions') or {})}")
    if problems:
        ctx.say("Something is missing. Run: ghidra-mcp setup check")
    return EXIT_ERROR if problems else EXIT_OK


def build_setup_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghidra-mcp setup",
        description="Find or install what headless mode needs: Ghidra, a JDK and the GhidraMCP "
        "extension jar built for that Ghidra. Nothing is downloaded or written without "
        "`install --yes`.",
        epilog="Data directory: ~/.ghidra-mcp (override: $GHIDRA_MCP_HOME). Exit codes: 0 ok, "
        "1 error, 3 install without --yes, 4 blocked.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ghidra-version", help="Ghidra version to use or install, e.g. 12.1.4")
    common.add_argument("--ghidra-dir", type=Path, help="use this Ghidra installation")
    common.add_argument("--jdk-dir", type=Path, help="use this JDK (must satisfy Ghidra)")
    common.add_argument("--no-ghidra-download", action="store_true",
                        help="never plan a Ghidra download; use an installed Ghidra or fail")
    common.add_argument("--projects-root", type=Path,
                        help="where open_binary keeps projects (default: ~/ghidra/projects if it "
                        "exists, else ~/ghidra-mcp/projects; no folder of the path may start with a dot)")
    check = sub.add_parser("check", parents=[common],
                           help="read-only checklist and the plan `install` would run")
    check.add_argument("--json", action="store_true", help="machine-readable output")
    check.add_argument("--offline", action="store_true", help="do not query any network service")
    install = sub.add_parser("install", parents=[common],
                             help="execute the plan (requires --yes)")
    install.add_argument("--yes", action="store_true",
                         help="consent to the downloads and writes listed in the plan")
    sub.add_parser("status", help="show the saved configuration")
    return parser


def run_setup(argv: Sequence[str], ctx: Context | None = None) -> int:
    args = build_setup_parser().parse_args(list(argv))
    if ctx is None:
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(errors="replace")  # type: ignore[union-attr]
            except (AttributeError, ValueError):
                pass
        ctx = make_context()
    handlers = {"check": cmd_check, "install": cmd_install, "status": cmd_status}
    try:
        return handlers[args.command](ctx, args)
    except KeyboardInterrupt:
        ctx.say("Interrupted; partial files were removed.")
        return EXIT_ERROR
