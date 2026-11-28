"""Packaging integration checks; run with python3 -m unittest discover -s scripts."""
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest
import zipfile

from package import package, ROOT


class PackagingTest(unittest.TestCase):
    def verify(self, archive):
        expected = archive.with_name(archive.name + ".sha256").read_text().split()[0]
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), expected)
        unpack = archive.parent / "unpack"
        unpack.mkdir()
        if archive.name.endswith(".zip"):
            with zipfile.ZipFile(archive) as stream:
                self.assertIsNone(stream.testzip())
                stream.extractall(unpack)
        else:
            with tarfile.open(archive) as stream:
                for member in stream.getmembers():
                    dest = (unpack / member.name).resolve()
                    self.assertTrue(dest.is_relative_to(unpack.resolve()))
                    self.assertTrue(member.isdir() or member.isfile())
                    if member.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                    else:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with stream.extractfile(member) as source:
                            dest.write_bytes(source.read())
                        dest.chmod(member.mode)
        folders = list(unpack.iterdir())
        self.assertEqual(len(folders), 1)
        bundle = folders[0]
        sums = (bundle / "SHA256SUMS").read_text().splitlines()
        expected_files = {"SHA256SUMS"}
        for line in sums:
            sha, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((bundle / name).read_bytes()).hexdigest(), sha)
            expected_files.add(name)
        actual_files = {p.relative_to(bundle).as_posix() for p in bundle.rglob("*") if p.is_file()}
        self.assertEqual(actual_files, expected_files)
        self.assertNotIn("config.json", actual_files)
        self.assertNotIn("backend.json", actual_files)
        self.assertTrue((bundle / "config.example.json").is_file())
        return bundle, json.loads((bundle / "BUILD-INFO.json").read_text())

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64"),
                         "native Linux amd64 smoke test")
    def test_native_tar_and_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = package("linux", "amd64", tmp, "test-snapshot")
            bundle, metadata = self.verify(archive)
            binary = bundle / "zed"
            self.assertTrue(binary.stat().st_mode & 0o111)
            version = json.loads(subprocess.check_output([str(binary), "version"], text=True))
            for key in ("version", "commit", "built_at", "source_state", "os", "arch"):
                self.assertEqual(version[key], metadata[key])
            self.assertEqual(version["version"], "test-snapshot")
            self.assertEqual(metadata["commit"], subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip())
            subprocess.run([str(binary), "check", "-config", str(bundle / "config.example.json")], check=True)
            capabilities = json.loads(subprocess.check_output([str(binary), "capabilities"], text=True))
            self.assertFalse(capabilities["field_tested_iran"])
            self.assertFalse(capabilities["quic"])

    def test_windows_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = package("windows", "amd64", tmp)
            bundle, metadata = self.verify(archive)
            self.assertTrue((bundle / "zed.exe").read_bytes().startswith(b"MZ"))
            self.assertEqual(metadata["os"], "windows")
            self.assertEqual(metadata["arch"], "amd64")
            self.assertFalse(metadata["includes_proxy_backend"])

    def test_invalid_target_or_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            for args in [("android", "amd64", tmp, None), ("linux", "amd64", tmp, "bad version")]:
                with self.assertRaises(ValueError):
                    package(*args)


if __name__ == "__main__":
    unittest.main()
