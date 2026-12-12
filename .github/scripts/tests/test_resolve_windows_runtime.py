"""Defensive checks for the Windows setup prerequisite resolver."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import resolve_windows_runtime as resolver


class RuntimeMetadataTests(unittest.TestCase):
    default_version = "10.0.16"

    def setUp(self):
        self.installer = {arch: f"sample-{arch}".encode() for arch in resolver.ARCHES}
        self.files = []
        for arch in resolver.ARCHES:
            _, url = resolver.expected_payload(self.default_version, arch)
            self.files.append({
                "rid": f"win-{arch}",
                "name": f"dotnet-runtime-win-{arch}.exe",
                "url": url,
                "hash": hashlib.sha512(self.installer[arch]).hexdigest(),
            })
        self.feed = {
            "channel-version": "10.0",
            "release-type": "lts",
            "support-phase": "active",
            "latest-runtime": self.default_version,
            "releases": [{"runtime": {"version": self.default_version, "files": self.files}}],
        }

    def test_one_feed_read_freezes_both_architectures(self):
        responses = {resolver.FEED: json.dumps(self.feed).encode()}
        responses.update({f["url"]: self.installer[f["rid"][4:]] for f in self.files})
        requested = []

        class Opener:
            def open(self, url, *, timeout):
                requested.append(url)
                return io.BytesIO(responses[url])

        snapshot = resolver.resolve(resolver.ARCHES, opener=Opener())
        self.assertEqual(requested, [resolver.FEED] + [f["url"] for f in self.files])
        for component in self.files:
            arch = component["rid"][4:]
            wix = resolver.wix_definitions(snapshot, arch)
            self.assertEqual(wix["DotNetRuntimeVersion"], self.default_version)
            self.assertEqual(wix["DotNetRuntimeFileName"], f"dotnet-runtime-{self.default_version}-win-{arch}.exe")
            self.assertEqual(wix["DotNetRuntimeDownloadUrl"], component["url"])
            self.assertEqual(wix["DotNetRuntimeSha512"], component["hash"])
            self.assertEqual(wix["DotNetRuntimeSize"], len(self.installer[arch]))

    def test_cli_writes_each_wix_definition_on_a_separate_line(self):
        snapshot = resolver.select_release(self.feed, resolver.ARCHES)
        for arch in resolver.ARCHES:
            snapshot["payloads"][arch]["size"] = len(self.installer[arch])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            path.write_text(json.dumps(snapshot), encoding="utf-8")
            for arch in resolver.ARCHES:
                with self.subTest(arch=arch):
                    result = subprocess.run(
                        [sys.executable, resolver.__file__, "--architecture", arch, "--snapshot", str(path)],
                        check=True, text=True, capture_output=True,
                    )
                    expected = resolver.wix_definitions(snapshot, arch)
                    self.assertEqual(dict(line.split("=", 1) for line in result.stdout.splitlines()),
                                     {key: str(value) for key, value in expected.items()})
                    self.assertEqual(len(result.stdout.splitlines()), 5)
                    self.assertNotIn(";", result.stdout)

    def test_other_channels_previews_and_vulnerable_patches_rejected(self):
        for version in ("11.0.1", "10.0.16-preview.1", "10.0.15", "10.0.16;malicious"):
            with self.subTest(version=version):
                self.feed["latest-runtime"] = version
                with self.assertRaises(ValueError):
                    resolver.select_release(self.feed, resolver.ARCHES)

    def test_non_lts_and_unsupported_feed_rejected(self):
        self.feed["support-phase"] = "eol"
        with self.assertRaisesRegex(ValueError, "supported"):
            resolver.select_release(self.feed, resolver.ARCHES)

    def test_missing_or_duplicate_payload_rejected(self):
        missing = self.files.pop()
        with self.assertRaisesRegex(ValueError, "got 0"):
            resolver.select_release(self.feed, resolver.ARCHES)
        self.files.extend((missing, missing))
        with self.assertRaisesRegex(ValueError, "got 2"):
            resolver.select_release(self.feed, resolver.ARCHES)

    def test_metadata_rejects_noncanonical_url(self):
        self.files[0]["url"] = self.files[0]["url"].replace("builds.dotnet.microsoft.com", "invalid.example")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            resolver.select_release(self.feed, resolver.ARCHES)

    def test_metadata_rejects_malformed_sha512(self):
        self.files[0]["hash"] = "not-a-sha512"
        with self.assertRaisesRegex(ValueError, "SHA-512"):
            resolver.select_release(self.feed, resolver.ARCHES)

    def test_payload_rejects_wrong_hash_and_empty_files(self):
        for payload in (b"other-data", b""):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValueError, "verification"):
                    resolver.measure_payload(io.BytesIO(payload), self.files[0]["hash"])

    def test_snapshot_rejects_invalid_size_and_wrong_architecture(self):
        snapshot = resolver.select_release(self.feed, resolver.ARCHES)
        for size in (0, -1, True, "1", resolver.MAX_INSTALLER_BYTES + 1):
            with self.subTest(size=size):
                snapshot["payloads"]["x64"]["size"] = size
                with self.assertRaisesRegex(ValueError, "size"):
                    resolver.wix_definitions(snapshot, "x64")
        snapshot["payloads"]["x64"] = snapshot["payloads"]["arm64"]
        with self.assertRaisesRegex(ValueError, "unexpected"):
            resolver.wix_definitions(snapshot, "x64")


if __name__ == "__main__":
    unittest.main()

