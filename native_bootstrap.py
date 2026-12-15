"""Pinned native dependencies for Lateo's libmceliece backend.

This module is called only by ``bootstrap.py``. It provisions the supported
upstream build flow into a repository-local prefix, with verified archives and
explicit recipe stamps. No system directory is modified.
"""

import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

NATIVE_RECIPE_VERSION = 1
STAMP_NAME = ".lateo-bootstrap.json"

# Keep the non-`pc` 6960119 variant used by the existing protocol and vectors.
# These are immutable upstream release archives, not moving-branch downloads.
COMPONENTS = (
    {
        "name": "librandombytes",
        "version": "20240318",
        "sha256": "fae6fb839096e54ce8abb6dc8ae46ed67b02034474e83cbda088eddd2e584641",
        "url": "https://randombytes.cr.yp.to/librandombytes-20240318.tar.gz",
    },
    {
        "name": "libcpucycles",
        "version": "20260901",
        "sha256": "c914c7275952ed00bb188e1170409c83b61abfd0b828cdb2b5a87275be43344e",
        "url": "https://cpucycles.cr.yp.to/libcpucycles-20260901.tar.gz",
    },
    {
        "name": "libmceliece",
        "version": "20260622",
        "sha256": "a30b93fcc51281881a31007c0b82cdfaff532a9d2dba87c7f99760f1f83266b7",
        "url": "https://lib.mceliece.org/libmceliece-20260622.tar.gz",
    },
)


class NativeBootstrapError(Exception):
    """Fatal native dependency condition with a user-facing diagnostic."""


def log(message: str) -> None:
    print(message, flush=True)


def native_prefix(native_dir: Path) -> Path:
    return native_dir / "prefix"


def native_library_dir(native_dir: Path) -> Path:
    return native_prefix(native_dir) / "lib"


def native_environment(native_dir: Path) -> dict[str, str]:
    """Return a child-process environment that finds the private prefix."""
    prefix = native_prefix(native_dir)
    env = os.environ.copy()
    for variable, directory in (
        ("CPATH", prefix / "include"),
        ("LIBRARY_PATH", prefix / "lib"),
        ("LD_LIBRARY_PATH", prefix / "lib"),
    ):
        current = env.get(variable)
        env[variable] = str(directory) + (os.pathsep + current if current else "")
    return env


def read_stamp(directory: Path) -> dict | None:
    try:
        with (directory / STAMP_NAME).open(encoding="utf-8") as stream:
            stamp = json.load(stream)
    except (OSError, json.JSONDecodeError):
        return None
    return stamp if isinstance(stamp, dict) else None


def write_stamp(directory: Path, payload: dict) -> None:
    (directory / STAMP_NAME).write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def stamp_payload(spec: dict, component: str) -> dict:
    return {
        "native_recipe_version": NATIVE_RECIPE_VERSION,
        "component": component,
        "name": spec["name"],
        "version": spec["version"],
        "archive_sha256": spec["sha256"],
    }


def source_stamp_matches(source_dir: Path, spec: dict) -> bool:
    return read_stamp(source_dir) == stamp_payload(spec, "native-source") and (
        source_dir / "configure"
    ).is_file()


def build_stamp_matches(build_dir: Path, spec: dict, native_dir: Path) -> bool:
    expected = stamp_payload(spec, "native-build")
    expected["prefix"] = str(native_prefix(native_dir))
    return read_stamp(build_dir) == expected and (build_dir / "configure").is_file()


def component_paths(native_dir: Path, spec: dict) -> tuple[Path, Path, Path]:
    directory_name = f"{spec['name']}-{spec['version']}"
    return (
        native_dir / "sources" / directory_name,
        native_dir / "build" / directory_name,
        native_dir.parent / "downloads" / f"{directory_name}.tar.gz",
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_archive(spec: dict, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    log(f"downloading {spec['url']}")
    try:
        with (
            urllib.request.urlopen(spec["url"], timeout=120) as response,
            partial.open("wb") as stream,
        ):
            shutil.copyfileobj(response, stream)
    except OSError as exc:
        partial.unlink(missing_ok=True)
        raise NativeBootstrapError(
            f"cannot download the {spec['name']} archive: {exc}"
        ) from exc
    partial.replace(destination)


def extract_archive(archive: Path, source_dir: Path) -> None:
    if source_dir.exists():
        shutil.rmtree(source_dir)
    source_dir.mkdir(parents=True)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            roots = {member.name.split("/", 1)[0] for member in members}
            if len(roots) != 1:
                raise NativeBootstrapError(
                    f"unexpected {archive.name} layout: {sorted(roots)}"
                )
            for member in members:
                parts = member.name.split("/", 1)
                if len(parts) != 2 or not parts[1]:
                    continue
                member.name = parts[1]
                tar.extract(member, path=source_dir, filter="data")
    except (tarfile.TarError, OSError) as exc:
        raise NativeBootstrapError(f"cannot extract {archive}: {exc}") from exc


def acquire_source(native_dir: Path, spec: dict, downloads_dir: Path) -> Path:
    source_dir, _, archive = component_paths(native_dir, spec)
    archive = downloads_dir / archive.name
    if source_stamp_matches(source_dir, spec):
        log(f"[ok] reusing pinned {spec['name']} source in {source_dir}")
        return source_dir
    if archive.is_file() and sha256_file(archive) == spec["sha256"]:
        log(f"[ok] reusing already downloaded archive {archive}")
    else:
        download_archive(spec, archive)
        actual = sha256_file(archive)
        if actual != spec["sha256"]:
            archive.unlink(missing_ok=True)
            raise NativeBootstrapError(
                f"{spec['name']} archive SHA-256 mismatch: got {actual}, "
                f"expected {spec['sha256']}"
            )
        log(f"[ok] {spec['name']} archive SHA-256 matches the documented value")
    extract_archive(archive, source_dir)
    write_stamp(source_dir, stamp_payload(spec, "native-source"))
    return source_dir


def run_native(command: list[str], *, cwd: Path, native_dir: Path) -> None:
    log(f"$ {' '.join(command)}")
    result = subprocess.run(
        command,
        cwd=cwd,
        env=native_environment(native_dir),
        check=False,
    )
    if result.returncode != 0:
        raise NativeBootstrapError(
            f"command failed with exit code {result.returncode}: {' '.join(command)}"
        )


def build_component(
    native_dir: Path, spec: dict, downloads_dir: Path, parallel: int
) -> None:
    source_dir = acquire_source(native_dir, spec, downloads_dir)
    _, build_dir, _ = component_paths(native_dir, spec)
    if build_dir.exists() and not build_stamp_matches(build_dir, spec, native_dir):
        shutil.rmtree(build_dir)
    if not (build_dir / "configure").is_file():
        build_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source_dir, build_dir)
    if not build_stamp_matches(build_dir, spec, native_dir):
        run_native(
            [sys.executable, "configure", f"--prefix={native_prefix(native_dir)}"],
            cwd=build_dir,
            native_dir=native_dir,
        )
    run_native(
        ["make", f"-j{parallel}", "install"], cwd=build_dir, native_dir=native_dir
    )
    payload = stamp_payload(spec, "native-build")
    payload["prefix"] = str(native_prefix(native_dir))
    write_stamp(build_dir, payload)


def find_library(prefix: Path, pattern: str) -> Path | None:
    candidates = sorted(
        path
        for path in (prefix / "lib").glob(pattern)
        if path.is_file() or path.is_symlink()
    )
    return candidates[-1] if candidates else None


def install_stamp_payload() -> dict:
    return {
        "native_recipe_version": NATIVE_RECIPE_VERSION,
        "component": "native-install",
        "components": {
            spec["name"]: {
                "version": spec["version"],
                "archive_sha256": spec["sha256"],
            }
            for spec in COMPONENTS
        },
    }


def verify_native(native_dir: Path) -> tuple[bool, list[str], dict[str, object]]:
    """Load the private libraries and verify the exact public KEM symbols."""
    prefix = native_prefix(native_dir)
    details: dict[str, object] = {}
    problems: list[str] = []
    if read_stamp(prefix) != install_stamp_payload():
        problems.append("native install stamp is missing or does not match the pins")
    randombytes_path = find_library(prefix, "librandombytes.so*")
    mceliece_path = find_library(prefix, "libmceliece.so*")
    if randombytes_path is None:
        problems.append("librandombytes.so* not found in the private prefix")
    if mceliece_path is None:
        problems.append("libmceliece.so* not found in the private prefix")
    if problems:
        return False, problems, details
    details["randombytes_path"] = str(randombytes_path)
    details["mceliece_path"] = str(mceliece_path)
    try:
        randombytes = ctypes.CDLL(str(randombytes_path), mode=ctypes.RTLD_GLOBAL)
        # randombytes is a public macro in randombytes.h; this is its ELF symbol.
        getattr(randombytes, "randombytes_internal_void_voidstar_longlong")
        mceliece = ctypes.CDLL(str(mceliece_path))
        for symbol in (
            "mceliece_kem_6960119_keypair",
            "mceliece_kem_6960119_enc",
            "mceliece_kem_6960119_dec",
        ):
            getattr(mceliece, symbol)
    except (OSError, AttributeError) as exc:
        problems.append(f"native library verification failed: {exc}")
    return not problems, problems, details


def emit_native_report(native_dir: Path) -> int:
    try:
        ok, problems, details = verify_native(native_dir)
        print(json.dumps({"ok": ok, "problems": problems, "details": details}))
    except Exception as exc:  # noqa: BLE001 - the parent needs the reason
        print(json.dumps({"ok": False, "problems": [str(exc)], "details": {}}))
        return 1
    return 0 if ok else 1


def inspect_native(native_dir: Path, bootstrap_script: Path) -> tuple[bool, str, dict]:
    command = [
        sys.executable,
        str(bootstrap_script),
        "--verify-native",
        str(native_dir),
    ]
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env=native_environment(native_dir),
        )
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except (OSError, subprocess.TimeoutExpired, ValueError, IndexError) as exc:
        return False, f"native verification child process failed: {exc}", {}
    if not isinstance(payload, dict) or "ok" not in payload:
        return False, "native verification child process returned invalid data", {}
    details = payload.get("details", {})
    if payload["ok"]:
        return True, "", details if isinstance(details, dict) else {}
    return False, "; ".join(payload.get("problems", [])) or "verification failed", details


def provision_native(
    native_dir: Path,
    downloads_dir: Path,
    parallel: int,
    tools: dict[str, tuple[str, str] | None],
    bootstrap_script: Path,
) -> dict[str, object]:
    ok, diagnostic, details = inspect_native(native_dir, bootstrap_script)
    if ok:
        log(f"[ok] pinned libmceliece backend already provisioned at {details['mceliece_path']}")
        return details
    missing = sorted(
        name for name in ("cc", "make", "valgrind") if tools.get(name) is None
    )
    if missing:
        raise NativeBootstrapError(
            f"cannot build libmceliece dependencies, missing tools: {', '.join(missing)}"
        )
    log(f"[..] provisioning pinned libmceliece backend: {diagnostic}")
    for spec in COMPONENTS:
        build_component(native_dir, spec, downloads_dir, parallel)
    write_stamp(native_prefix(native_dir), install_stamp_payload())
    ok, diagnostic, details = inspect_native(native_dir, bootstrap_script)
    if not ok:
        raise NativeBootstrapError(
            f"the freshly built libmceliece backend does not verify: {diagnostic}"
        )
    log(f"[ok] built and verified libmceliece 20260622 at {details['mceliece_path']}")
    return details
