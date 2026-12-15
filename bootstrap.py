#!/usr/bin/env python3
"""Idempotent environment bootstrap for the Lateo POC.

The development environment documented in the README is not persistent:
local source and build trees, installed Python packages, environment
variables and temporary directories can disappear between sessions or
after a sandbox reset.  This script is the single entry point that
verifies or restores that environment, and it is safe to rerun: on a
valid environment it downloads, configures and builds nothing.

What the bootstrap does
-----------------------
* Checks the required toolchain: Python 3.12, a C compiler, CMake, Ninja,
  Git, Make and Valgrind. The script never installs system packages;
  missing tools produce a diagnostic instead.
* Checks the Python dependencies pinned in ``requirements.txt`` and
  installs them with pip only when one is missing or at a different
  version.
* Verifies the local liboqs and libmceliece shared libraries by loading
  them with ctypes and checking versions, algorithms and public symbols.
  A library that merely exists on disk is not considered valid.  The
  script itself never imports the ``oqs`` package: liboqs-python has an
  on-demand installer that would silently build a different, unpinned
  liboqs into ``~/_oqs``, and the bootstrap must never trigger it.
* When a library is missing or incompatible, the bootstrap downloads only
  immutable pinned archives, verifies their documented SHA-256 values,
  extracts them and builds the documented minimal liboqs configuration and
  the upstream libmceliece dependency flow. Any mismatch is a hard error:
  the bootstrap never falls back to unverified or different source.

Modes and options
-----------------
``--check``    Report the environment status without modifying anything
               and without network access; exit code 0 means every
               component required for building and running the POC is
               present and valid.
``--version``  Print the bootstrap version.
``--source-dir``, ``--build-dir``, ``--native-dir``, ``--downloads-dir``
               Override the local artifact directories.  Defaults live
               below the repository root and match the README.
``--parallel`` Build jobs passed to ``cmake --build`` (default 2, the
               value used by the recorded validation and CI).

Local, non-persistent artifacts
-------------------------------
``liboqs/`` (extracted source), ``liboqs-build/`` (build tree with
``lib/liboqs.so.*``), ``native/`` (McEliece sources, builds and private
prefix) and ``downloads/`` (source archives) are gitignored scratch directories.  They can be deleted at any time; rerunning this
script recreates whatever is missing.  Each directory keeps a hidden
``.lateo-bootstrap.json`` stamp describing what was provisioned, so a
recipe change (new pin, new flags, new bootstrap version) triggers a
clean re-provision instead of reusing stale artifacts.
"""

import argparse
import ctypes
import hashlib
import importlib.metadata
import json
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

from native_bootstrap import (
    NativeBootstrapError,
    emit_native_report,
    inspect_native,
    native_library_dir,
    provision_native,
)

BOOTSTRAP_VERSION = 3

# Documented liboqs pin: see the "Dipendenze" section of the README.  The
# recorded validation uses liboqs 0.18.0-dev at this commit.  The immutable
# commit URL and archive SHA-256 keep upstream branch movement out of builds.
LIBOQS_COMMIT = "b1cbbb105ca2e1822ccbf8e981cd7a966ec23244"
LIBOQS_ARCHIVE_SHA256 = (
    "9562d5d94cbc1a93314382346d418b3da67bce1955a70bad08e55942628a9cae"
)
LIBOQS_ARCHIVE_URL = (
    "https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/"
    + LIBOQS_COMMIT
)
LIBOQS_EXPECTED_VERSION = "0.18.0-dev"

# Public liboqs algorithm names still required by the ROBUST profile.
# Classic McEliece is provided separately by the pinned libmceliece backend.
REQUIRED_KEMS = ("sntrup761",)
REQUIRED_SIGS = ("SLH_DSA_PURE_SHA2_192S",)

# Minimal build configuration documented in the README and used by CI.
CMAKE_CONFIGURATION = (
    "BUILD_SHARED_LIBS=ON",
    "OQS_BUILD_ONLY_LIB=ON",
    (
        "OQS_MINIMAL_BUILD=KEM_ntruprime_sntrup761;"
        "SIG_slh_dsa_pure_sha2_192s"
    ),
)

PYTHON_REQUIRED = (3, 12)
STAMP_NAME = ".lateo-bootstrap.json"
TOOLS_HINT = (
    "install them with your distribution package manager; CI uses: "
    "sudo apt-get install --yes --no-install-recommends "
    "build-essential cmake ninja-build libssl-dev valgrind"
)


class BootstrapError(Exception):
    """Fatal condition with a user-facing diagnostic."""


def log(message: str = "") -> None:
    print(message, flush=True)


def run_stream(command: list[str]) -> None:
    """Run a command with inherited output; raise on failure."""
    log(f"$ {' '.join(command)}")
    result = subprocess.run(command, check=False)
    if result.returncode != 0:
        raise BootstrapError(
            f"command failed with exit code {result.returncode}: "
            f"{' '.join(command)}"
        )


# ---------------------------------------------------------------------------
# Component checks
# ---------------------------------------------------------------------------

def check_python() -> tuple[bool, str]:
    version = sys.version_info[:2]
    detail = (
        f"Python {sys.version.split()[0]} "
        f"(required {PYTHON_REQUIRED[0]}.{PYTHON_REQUIRED[1]})"
    )
    return version == PYTHON_REQUIRED, detail


def probe_tool(candidates: tuple[str, ...]) -> tuple[str, str] | None:
    """Return (name, first version line) for the first usable candidate."""
    for name in candidates:
        path = shutil.which(name)
        if path is None:
            continue
        try:
            proc = subprocess.run(
                [path, "--version"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        lines = (proc.stdout or proc.stderr).strip().splitlines()
        return name, lines[0].strip() if lines else name
    return None


def parse_requirements(path: Path) -> list[tuple[str, str]]:
    """Parse exact `name==version` pins from requirements.txt."""
    pins: list[tuple[str, str]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "==" not in line:
            raise BootstrapError(
                f"unsupported requirements.txt entry, expected name==version: {raw!r}"
            )
        name, _, version = line.partition("==")
        pins.append((name.strip(), version.strip()))
    if not pins:
        raise BootstrapError("requirements.txt contains no pinned dependencies")
    return pins


def check_python_packages(root: Path) -> list[tuple[str, str, str | None, bool]]:
    """Return (name, pinned, installed, ok) for every pinned package.

    Uses importlib.metadata only: importing the packages themselves could
    trigger liboqs-python's on-demand installer.
    """
    status = []
    for name, pinned in parse_requirements(root / "requirements.txt"):
        try:
            installed = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            installed = None
        status.append((name, pinned, installed, installed == pinned))
    return status


def locate_library(build_dir: Path) -> tuple[Path | None, str | None]:
    """Find a loadable liboqs shared library in the build directory."""
    lib_dir = build_dir / "lib"
    if not lib_dir.is_dir():
        return None, f"no library directory: {lib_dir}"
    candidates = sorted(
        path
        for path in lib_dir.glob("liboqs.so*")
        if path.is_file() or path.is_symlink()
    )
    if not candidates:
        return None, f"no liboqs.so* files under {lib_dir}"
    errors = []
    for candidate in candidates:
        try:
            ctypes.CDLL(str(candidate))
        except OSError as exc:
            errors.append(f"{candidate.name}: {exc}")
        else:
            return candidate, None
    return None, "; ".join(errors)


def verify_library(path: Path) -> tuple[bool, list[str], dict[str, object]]:
    """Load the library with ctypes and check version and algorithms.

    Must run in a process that has not loaded liboqs before: the dynamic
    loader caches dlopen results by path, so a library replaced during the
    lifetime of the process would otherwise keep serving the old object.
    """
    problems: list[str] = []
    details: dict[str, object] = {}
    try:
        library = ctypes.CDLL(str(path))
    except OSError as exc:
        return False, [f"cannot load {path}: {exc}"], details
    try:
        library.OQS_version.restype = ctypes.c_char_p
        library.OQS_KEM_alg_is_enabled.argtypes = [ctypes.c_char_p]
        library.OQS_KEM_alg_is_enabled.restype = ctypes.c_int
        library.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
        library.OQS_SIG_alg_is_enabled.restype = ctypes.c_int
    except AttributeError:
        return (
            False,
            [f"{path} does not export the liboqs introspection API"],
            details,
        )
    version = library.OQS_version().decode("utf-8", "replace")
    details["oqs_version"] = version
    if version != LIBOQS_EXPECTED_VERSION:
        problems.append(
            f"OQS_version() reports {version!r}, expected {LIBOQS_EXPECTED_VERSION!r}"
        )
    for name in REQUIRED_KEMS:
        enabled = bool(library.OQS_KEM_alg_is_enabled(name.encode("ascii")))
        details[f"kem {name}"] = "enabled" if enabled else "NOT enabled"
        if not enabled:
            problems.append(f"KEM {name!r} is not enabled in this library")
    for name in REQUIRED_SIGS:
        enabled = bool(library.OQS_SIG_alg_is_enabled(name.encode("ascii")))
        details[f"sig {name}"] = "enabled" if enabled else "NOT enabled"
        if not enabled:
            problems.append(f"signature algorithm {name!r} is not enabled")
    return not problems, problems, details


def check_library(build_dir: Path) -> tuple[bool, str, dict[str, object]]:
    """Locate and verify the library in the current process."""
    path, problem = locate_library(build_dir)
    if path is None:
        return False, problem or "library not found", {}
    ok, problems, details = verify_library(path)
    details["path"] = str(path)
    return ok, "; ".join(problems), details


def inspect_library(build_dir: Path) -> tuple[bool, str, dict[str, object]]:
    """Verify the library in a short-lived child process.

    The child loads liboqs with a fresh dlopen context, so a library that
    was replaced by a rebuild during this run is inspected accurately.
    The parent process never loads liboqs itself, which also keeps it
    independent from liboqs-python's on-demand installer.
    """
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--verify-library",
        str(build_dir),
    ]
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, timeout=120, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"library verification child process failed: {exc}", {}
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        stderr = proc.stderr.strip().splitlines()
        detail = stderr[-1] if stderr else proc.stdout.strip()[:200]
        return False, f"library verification child process failed: {detail}", {}
    if not isinstance(payload, dict) or "ok" not in payload:
        return False, "library verification child process returned invalid data", {}
    details = payload.get("details", {})
    if not isinstance(details, dict):
        details = {}
    if payload["ok"]:
        return True, "", details
    problem = payload.get("problem") or "; ".join(payload.get("problems", []))
    return False, problem or "library verification failed", details


def emit_library_report(build_dir: Path) -> int:
    """Internal `--verify-library` entry point: print one JSON object."""
    try:
        ok, diagnostic, details = check_library(build_dir)
        problems = [] if ok else [diagnostic]
        print(json.dumps({"ok": ok, "problems": problems, "details": details}))
    except Exception as exc:  # noqa: BLE001 - the parent needs the reason
        print(json.dumps({"ok": False, "problems": [str(exc)], "details": {}}))
        return 1
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# Provisioning: source acquisition and build
# ---------------------------------------------------------------------------

def read_stamp(directory: Path) -> dict | None:
    try:
        with (directory / STAMP_NAME).open(encoding="utf-8") as stream:
            stamp = json.load(stream)
    except (OSError, json.JSONDecodeError):
        return None
    return stamp if isinstance(stamp, dict) else None


def write_stamp(directory: Path, payload: dict) -> None:
    path = directory / STAMP_NAME
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def source_stamp_matches(source_dir: Path) -> bool:
    stamp = read_stamp(source_dir)
    return bool(
        stamp
        and stamp.get("bootstrap_version") == BOOTSTRAP_VERSION
        and stamp.get("component") == "liboqs-source"
        and stamp.get("commit") == LIBOQS_COMMIT
        and stamp.get("archive_sha256") == LIBOQS_ARCHIVE_SHA256
        and (source_dir / "CMakeLists.txt").is_file()
    )


def build_stamp_matches(build_dir: Path) -> bool:
    stamp = read_stamp(build_dir)
    return bool(
        stamp
        and stamp.get("bootstrap_version") == BOOTSTRAP_VERSION
        and stamp.get("component") == "liboqs-build"
        and stamp.get("commit") == LIBOQS_COMMIT
        and stamp.get("archive_sha256") == LIBOQS_ARCHIVE_SHA256
        and stamp.get("cmake_configuration") == list(CMAKE_CONFIGURATION)
        and (build_dir / "CMakeCache.txt").is_file()
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_archive(destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    log(f"downloading {LIBOQS_ARCHIVE_URL}")
    try:
        with (
            urllib.request.urlopen(LIBOQS_ARCHIVE_URL, timeout=120) as response,
            partial.open("wb") as stream,
        ):
            shutil.copyfileobj(response, stream)
    except OSError as exc:
        partial.unlink(missing_ok=True)
        raise BootstrapError(f"cannot download the liboqs archive: {exc}") from exc
    partial.replace(destination)


def extract_archive(archive: Path, source_dir: Path) -> None:
    """Extract the archive into source_dir, stripping the top-level dir."""
    if source_dir.exists():
        # A stale or partially extracted tree must never be reused.
        shutil.rmtree(source_dir)
    source_dir.mkdir(parents=True)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            roots = {member.name.split("/", 1)[0] for member in members}
            if len(roots) != 1:
                raise BootstrapError(
                    "unexpected archive layout: expected a single top-level "
                    f"directory, found {sorted(roots)}"
                )
            for member in members:
                parts = member.name.split("/", 1)
                if len(parts) != 2 or not parts[1]:
                    continue  # skip the top-level directory entry itself
                member.name = parts[1]
                tar.extract(member, path=source_dir, filter="data")
    except (tarfile.TarError, OSError) as exc:
        raise BootstrapError(f"cannot extract {archive}: {exc}") from exc


def acquire_source(source_dir: Path, downloads_dir: Path) -> None:
    """Make the pinned liboqs source available in source_dir."""
    if source_stamp_matches(source_dir):
        log(f"[ok] reusing pinned liboqs source in {source_dir}")
        return
    log("[..] provisioning the pinned liboqs source")
    archive = downloads_dir / f"liboqs-{LIBOQS_COMMIT}.tar.gz"
    if archive.is_file() and sha256_file(archive) == LIBOQS_ARCHIVE_SHA256:
        log(f"[ok] reusing already downloaded archive {archive}")
    else:
        download_archive(archive)
        actual = sha256_file(archive)
        if actual != LIBOQS_ARCHIVE_SHA256:
            archive.unlink(missing_ok=True)
            raise BootstrapError(
                "liboqs archive SHA-256 mismatch: got "
                f"{actual}, expected {LIBOQS_ARCHIVE_SHA256}; refusing to "
                "build unverified source"
            )
        log("[ok] archive SHA-256 matches the documented value")
    extract_archive(archive, source_dir)
    write_stamp(
        source_dir,
        {
            "bootstrap_version": BOOTSTRAP_VERSION,
            "component": "liboqs-source",
            "commit": LIBOQS_COMMIT,
            "archive_sha256": LIBOQS_ARCHIVE_SHA256,
        },
    )
    log(f"[ok] liboqs source extracted to {source_dir}")


def build_library(source_dir: Path, build_dir: Path, parallel: int) -> None:
    """Configure (if needed) and build liboqs; incremental when possible."""
    if build_dir.exists() and not build_stamp_matches(build_dir):
        # A foreign or stale build tree is never reused across recipes.
        shutil.rmtree(build_dir)
    if not (build_dir / "CMakeCache.txt").is_file():
        log("[..] configuring liboqs with the documented minimal CMake flags")
        run_stream(
            [
                "cmake",
                "-S",
                str(source_dir),
                "-B",
                str(build_dir),
                "-GNinja",
                *(f"-D{flag}" for flag in CMAKE_CONFIGURATION),
            ]
        )
    else:
        log("[ok] existing build tree matches the documented recipe")
    log(
        f"[..] building liboqs (ninja, parallel {parallel}); "
        "the first build can take several minutes"
    )
    run_stream(["cmake", "--build", str(build_dir), "--parallel", str(parallel)])


def provision_library(
    source_dir: Path,
    build_dir: Path,
    downloads_dir: Path,
    parallel: int,
    tools: dict[str, tuple[str, str] | None],
) -> dict[str, object]:
    """Ensure a verified, pinned liboqs library exists in build_dir."""
    ok, diagnostic, details = inspect_library(build_dir)
    if ok:
        log(
            f"[ok] liboqs {details['oqs_version']} already provisioned at "
            f"{details['path']}; all required algorithms are enabled"
        )
        return details

    if details:
        log("[..] the existing liboqs library is incompatible:")
        log(f"     {diagnostic}")
    else:
        log(f"[..] no usable liboqs library: {diagnostic}")

    missing = sorted(
        name for name in ("cc", "cmake", "ninja", "git") if tools.get(name) is None
    )
    if missing:
        raise BootstrapError(
            f"cannot build liboqs, missing tools: {', '.join(missing)} ({TOOLS_HINT})"
        )

    acquire_source(source_dir, downloads_dir)
    incremental = build_stamp_matches(build_dir)
    build_library(source_dir, build_dir, parallel)
    ok, diagnostic, details = inspect_library(build_dir)
    if not ok and incremental:
        # The incremental path may have reused a stale tree (for example a
        # cache reconfigured by hand): retry once from a clean build tree.
        log(f"[..] rebuilt library still fails verification: {diagnostic}")
        log("[..] retrying once from a clean build tree")
        shutil.rmtree(build_dir)
        build_library(source_dir, build_dir, parallel)
        ok, diagnostic, details = inspect_library(build_dir)
    if not ok:
        raise BootstrapError(
            "the freshly built liboqs library does not verify: " f"{diagnostic}"
        )
    write_stamp(
        build_dir,
        {
            "bootstrap_version": BOOTSTRAP_VERSION,
            "component": "liboqs-build",
            "commit": LIBOQS_COMMIT,
            "archive_sha256": LIBOQS_ARCHIVE_SHA256,
            "cmake_configuration": list(CMAKE_CONFIGURATION),
            "oqs_version": details["oqs_version"],
        },
    )
    log(
        f"[ok] built and verified liboqs {details['oqs_version']} at "
        f"{details['path']} with all required algorithms enabled"
    )
    return details


# ---------------------------------------------------------------------------
# Reporting and entry point
# ---------------------------------------------------------------------------

def print_status(label: str, ok: bool | None, detail: str = "") -> None:
    marker = "[ok]" if ok else "[!!]" if ok is False else "[--]"
    line = f"{marker} {label}"
    if detail:
        line = f"{line}: {detail}"
    log(line)


def install_python_packages(root: Path) -> None:
    log("[..] installing Python dependencies from requirements.txt")
    run_stream(
        [sys.executable, "-m", "pip", "install", "-r", str(root / "requirements.txt")]
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bootstrap.py",
        description=(
            "Idempotent bootstrap for the Lateo POC development environment: "
            "verifies or provisions the pinned liboqs library and the pinned "
            "Python dependencies. Safe to rerun; rebuilds only what is "
            "missing or incompatible."
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "only report the environment status; never modify anything and "
            "never touch the network (exit code 0 means fully usable)"
        ),
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=None,
        help="liboqs source directory (default: <repo>/liboqs)",
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=None,
        help="liboqs build directory (default: <repo>/liboqs-build)",
    )
    parser.add_argument(
        "--native-dir",
        type=Path,
        default=None,
        help="libmceliece sources, builds and private prefix (default: <repo>/native)",
    )
    parser.add_argument(
        "--downloads-dir",
        type=Path,
        default=None,
        help="directory for downloaded source archives (default: <repo>/downloads)",
    )
    parser.add_argument(
        "--parallel",
        type=int,
        default=2,
        help="build jobs for cmake --build (default: 2, as documented)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"lateo-poc bootstrap {BOOTSTRAP_VERSION}",
    )
    parser.add_argument(
        "--verify-library",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
    )  # internal: used to inspect the library in a fresh child process
    parser.add_argument(
        "--verify-native",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
    )  # internal: used to inspect libmceliece with its private dependencies
    args = parser.parse_args(argv)
    if args.parallel < 1:
        parser.error("--parallel must be a positive integer")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    root = Path(__file__).resolve().parent
    if args.verify_library is not None:
        # Internal child entry point; must emit exactly one JSON object.
        return emit_library_report(args.verify_library)
    if args.verify_native is not None:
        # Internal child entry point; must emit exactly one JSON object.
        return emit_native_report(args.verify_native)
    source_dir = (args.source_dir or root / "liboqs").resolve()
    build_dir = (args.build_dir or root / "liboqs-build").resolve()
    native_dir = (args.native_dir or root / "native").resolve()
    downloads_dir = (args.downloads_dir or root / "downloads").resolve()
    if len({source_dir, build_dir, native_dir, downloads_dir}) != 4:
        log("[!!] source, build, native and downloads directories must be distinct")
        return 1

    log(f"== Lateo POC bootstrap (version {BOOTSTRAP_VERSION}) ==")
    if args.check:
        log("mode: check only (nothing will be modified)")
    if platform.system() != "Linux":
        # The documented flow relies on ELF shared libraries and LD_LIBRARY_PATH.
        log(f"[!!] unsupported platform {platform.system()}: the bootstrap "
            "currently supports Linux only")
        return 1

    failures = 0

    ok, detail = check_python()
    print_status("Python interpreter", ok, detail)
    if not ok and not args.check:
        # Provisioning with the wrong interpreter is refused outright; the
        # check-only report continues so the full status is still visible.
        return 1

    tools = {
        "cc": probe_tool(("cc", "gcc", "clang")),
        "cmake": probe_tool(("cmake",)),
        "ninja": probe_tool(("ninja", "ninja-build")),
        "git": probe_tool(("git",)),
        "make": probe_tool(("make",)),
        "valgrind": probe_tool(("valgrind",)),
    }
    for role, probed in tools.items():
        if probed is None:
            print_status(f"tool {role}", False, "not found")
        else:
            print_status(f"tool {role}", True, probed[1])

    packages = check_python_packages(root)
    packages_ok = True
    for name, pinned, installed, ok_package in packages:
        if ok_package:
            print_status(f"Python package {name}", True, f"{pinned} installed")
        elif installed is None:
            print_status(f"Python package {name}", False, "not installed")
            packages_ok = False
        else:
            print_status(
                f"Python package {name}",
                False,
                f"{installed} installed, requirements pin {pinned}",
            )
            packages_ok = False

    library_ok, diagnostic, details = inspect_library(build_dir)
    if library_ok:
        print_status(
            "liboqs library",
            True,
            f"{details['path']} (OQS_version() {details['oqs_version']})",
        )
        for name in REQUIRED_KEMS:
            print_status(f"required KEM {name}", True, details[f"kem {name}"])
        for name in REQUIRED_SIGS:
            print_status(f"required SIG {name}", True, details[f"sig {name}"])
    else:
        if details.get("path"):
            print_status("liboqs library", False, f"{details['path']}: {diagnostic}")
        else:
            print_status("liboqs library", False, diagnostic)
    native_ok, native_diagnostic, native_details = inspect_native(
        native_dir, Path(__file__).resolve()
    )
    if native_ok:
        print_status(
            "libmceliece library", True, str(native_details["mceliece_path"])
        )
    else:
        print_status("libmceliece library", False, native_diagnostic)
    if source_stamp_matches(source_dir):
        log(
            f"[--] local artifacts: pinned source in {source_dir} is reusable; "
            "build and downloads directories are local scratch state"
        )

    if args.check:
        # Strict report: everything required for build and test must be present.
        if not ok:
            failures += 1
        missing_tools = sorted(
            name for name, probed in tools.items() if probed is None
        )
        if missing_tools:
            log(f"[!!] missing tools: {', '.join(missing_tools)} ({TOOLS_HINT})")
            failures += 1
        if not packages_ok:
            log("[!!] Python dependencies are missing or incompatible")
            failures += 1
        if not library_ok:
            log("[!!] no verified liboqs library: run the bootstrap without "
                "--check to provision it")
            failures += 1
        if not native_ok:
            log("[!!] no verified libmceliece backend: run the bootstrap without "
                "--check to provision it")
            failures += 1
        log(
            "environment status: COMPLETE"
            if failures == 0
            else f"environment status: INCOMPLETE ({failures} problem group(s))"
        )
        return 1 if failures else 0

    # Full mode: provision only what is missing or incompatible.
    if not library_ok:
        # Missing build tools are diagnosed by provision_library.
        library_details = provision_library(
            source_dir, build_dir, downloads_dir, args.parallel, tools
        )
    else:
        missing_tools = sorted(
            name for name, probed in tools.items() if probed is None
        )
        if missing_tools:
            # The environment is usable for tests and the demo; a future
            # rebuild would need the tools, so report them without failing.
            log(
                f"[--] note: tools not needed now (liboqs already provisioned) "
                f"but missing for a future rebuild: {', '.join(missing_tools)} "
                f"({TOOLS_HINT})"
            )
        library_details = details

    # Install build-time Python modules before configuring libmceliece, whose
    # instruction-set checks use the same interpreter as this bootstrap.
    if not packages_ok:
        install_python_packages(root)
        packages = check_python_packages(root)
        if not all(ok_package for _, _, _, ok_package in packages):
            for name, pinned, installed, ok_package in packages:
                if not ok_package:
                    print_status(
                        f"Python package {name}",
                        False,
                        f"expected {pinned}, found {installed}",
                    )
            raise BootstrapError(
                "Python dependencies are still missing or incompatible after "
                "pip install"
            )
        log("[ok] Python dependencies installed from requirements.txt")

    if not native_ok:
        provision_native(
            native_dir,
            downloads_dir,
            args.parallel,
            tools,
            Path(__file__).resolve(),
        )

    lib_dir = Path(str(library_details["path"])).parent
    log("")
    log("Environment ready.")
    log("Before running the tests or the demo, make the pinned libraries visible:")
    log(
        f'  export LD_LIBRARY_PATH="{lib_dir}:{native_library_dir(native_dir)}'
        '${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"'
    )
    log("Then run:")
    log("  python3 -m unittest discover -s tests -v")
    log("  python3 demo.py")
    log(
        "Note: importing oqs without this export can trigger liboqs-python's "
        "on-demand installer, which builds a different, unpinned liboqs into "
        "~/_oqs; the liboqs/liboqs-python version warning documented in the "
        "README is expected and stays visible in test and demo output."
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (BootstrapError, NativeBootstrapError) as error:
        log(f"[error] {error}")
        sys.exit(1)
    except KeyboardInterrupt:
        log("[error] interrupted")
        sys.exit(130)
