#!/usr/bin/env python3
"""Build one test bundle using Go + the Python standard library (no pip deps)."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TARGETS = {("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"),
           ("windows", "arm64"), ("android", "arm64")}
# An explicit allowlist: never glob local configs, credentials or backend binaries.
CONTENTS = {
    "README.md": "README.md",
    "docs/architecture.md": "docs/architecture.md",
    "docs/backend.md": "docs/backend.md",
    "docs/testing-builds.md": "docs/testing-builds.md",
    "examples/zed-config.json": "config.example.json",
    "examples/xray-socks-direct.json": "examples/xray-socks-direct.json",
    "examples/sing-box-socks-direct.json": "examples/sing-box-socks-direct.json",
}


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def package(goos, goarch, output, version=None):
    if (goos, goarch) not in TARGETS:
        raise ValueError("unsupported target")
    commit = command("git", "rev-parse", "HEAD")
    version = version or "snapshot-" + commit[:12]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,80}", version):
        raise ValueError("version must be 1..81 safe ASCII characters")
    stamp = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    built_at = stamp.isoformat().replace("+00:00", "Z")
    state = "dirty" if command("git", "status", "--porcelain") else "clean"
    target = f"zed-{goos}-{goarch}"
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zed-package-") as tmp:
        bundle = Path(tmp) / target
        bundle.mkdir()
        exe = bundle / ("zed.exe" if goos == "windows" else "zed")
        flags = (f"-s -w -X main.version={version} -X main.commit={commit} "
                 f"-X main.buildDate={built_at} -X main.sourceState={state}")
        env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0", GOTOOLCHAIN="local")
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags", flags,
                        "-o", str(exe), "./cmd/zed"], cwd=ROOT, env=env, check=True)
        exe.chmod(0o755)
        for source, destination in CONTENTS.items():
            dest = bundle / destination
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / source, dest)
        metadata = {"version": version, "commit": commit, "built_at": built_at,
                    "source_state": state, "go": command("go", "version"),
                    "os": goos, "arch": goarch, "cgo_enabled": False,
                    "android_apk": False, "includes_proxy_backend": False}
        (bundle / "BUILD-INFO.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        files = sorted(path for path in bundle.rglob("*") if path.is_file())
        (bundle / "SHA256SUMS").write_text(
            "".join(f"{digest(path)}  {path.relative_to(bundle).as_posix()}\n" for path in files),
            encoding="utf-8")
        if goos == "windows":
            archive = output / (target + ".zip")
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as stream:
                for path in sorted(bundle.rglob("*")):
                    if path.is_file():
                        stream.write(path, path.relative_to(bundle.parent).as_posix())
        else:
            archive = output / (target + ".tar.gz")
            with tarfile.open(archive, "w:gz") as stream:
                stream.add(bundle, arcname=target)
    checksum = archive.with_name(archive.name + ".sha256")
    checksum.write_text(f"{digest(archive)}  {archive.name}\n", encoding="utf-8")
    print(archive)
    print(checksum)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os", required=True, choices=sorted({t[0] for t in TARGETS}))
    parser.add_argument("--arch", required=True, choices=["amd64", "arm64"])
    parser.add_argument("--output", default=str(ROOT / "dist"))
    parser.add_argument("--version", help="default: snapshot-<commit>")
    args = parser.parse_args()
    if (args.os, args.arch) not in TARGETS:
        parser.error("unsupported OS/architecture combination")
    if args.version is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,80}", args.version):
        parser.error("version must be 1..81 safe ASCII characters")
    package(args.os, args.arch, args.output, args.version)


if __name__ == "__main__":
    main()
