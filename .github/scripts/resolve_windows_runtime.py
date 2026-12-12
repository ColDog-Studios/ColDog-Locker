#!/usr/bin/env python3
"""Freeze verified Microsoft .NET 10 base-runtime prerequisites for WiX Burn."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.request import HTTPRedirectHandler, build_opener

MICROSOFT = "https://builds.dotnet.microsoft.com/dotnet"
FEED = f"{MICROSOFT}/release-metadata/10.0/releases.json"
ARCHES = ("x64", "arm64")
MINIMUM_PATCH = 16  # December 2026 .NET security servicing floor.
MAX_METADATA_BYTES = 8 * 1024 * 1024
MAX_INSTALLER_BYTES = 128 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    """Only the exact versioned Microsoft URLs are allowed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"unexpected redirect from {req.full_url}")


def exactly_one(items, label):
    matches = list(items)
    if len(matches) != 1:
        raise ValueError(f"expected one {label}; got {len(matches)}")
    return matches[0]


def stable_version(version):
    if not isinstance(version, str):
        raise ValueError("missing .NET 10 runtime version")
    match = re.fullmatch(r"10\.0\.(0|[1-9][0-9]*)", version, re.ASCII)
    if not match or int(match.group(1)) < MINIMUM_PATCH:
        raise ValueError(f"expected stable .NET 10.0.{MINIMUM_PATCH} or newer, got {version!r}")
    return version


def expected_payload(version, arch):
    name = f"dotnet-runtime-{version}-win-{arch}.exe"
    return name, f"{MICROSOFT}/Runtime/{version}/{name}"


def validate_hash(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{128}", value):
        raise ValueError("expected a Microsoft SHA-512 hash")
    return value.lower()


def select_release(metadata, architectures):
    if (metadata["channel-version"] != "10.0" or metadata["release-type"] != "lts"
            or metadata["support-phase"] not in ("active", "maintenance")):
        raise ValueError("expected a supported Microsoft .NET 10 LTS channel")
    version = stable_version(metadata["latest-runtime"])
    release = exactly_one(
        (r for r in metadata["releases"] if r.get("runtime", {}).get("version") == version),
        f".NET runtime {version} release",
    )
    payloads = {}
    for arch in architectures:
        name, url = expected_payload(version, arch)
        file = exactly_one(
            (f for f in release["runtime"]["files"]
             if f.get("rid") == f"win-{arch}" and f.get("name") == f"dotnet-runtime-win-{arch}.exe"),
            f".NET base-runtime installer for {arch}",
        )
        if file["url"] != url:
            raise ValueError(f"unexpected Microsoft runtime EXE location for {arch}")
        payloads[arch] = {"name": name, "url": url, "sha512": validate_hash(file["hash"])}
    return {"version": version, "payloads": payloads}


def measure_payload(stream, expected_hash):
    digest = hashlib.sha512()
    size = 0
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        size += len(chunk)
        if size > MAX_INSTALLER_BYTES:
            raise ValueError("Microsoft runtime payload exceeds size limit")
        digest.update(chunk)
    if not size or digest.hexdigest() != expected_hash:
        raise ValueError("Microsoft runtime payload failed SHA-512 verification")
    return size


def resolve(architectures, opener=None):
    opener = opener or build_opener(NoRedirect())
    with opener.open(FEED, timeout=30) as response:
        raw = response.read(MAX_METADATA_BYTES + 1)
    if len(raw) > MAX_METADATA_BYTES:
        raise ValueError("Microsoft runtime metadata exceeds size limit")
    snapshot = select_release(json.loads(raw), architectures)
    for payload in snapshot["payloads"].values():
        with opener.open(payload["url"], timeout=30) as response:
            payload["size"] = measure_payload(response, payload["sha512"])
    return snapshot


def wix_definitions(snapshot, arch):
    version = stable_version(snapshot["version"])
    payload = snapshot["payloads"][arch]
    name, url = expected_payload(version, arch)
    if payload["name"] != name or payload["url"] != url:
        raise ValueError(f"unexpected runtime snapshot payload for {arch}")
    digest = validate_hash(payload["sha512"])
    size = payload["size"]
    if type(size) is not int or not 0 < size <= MAX_INSTALLER_BYTES:
        raise ValueError("invalid runtime snapshot payload size")
    return {
        "DotNetRuntimeVersion": version,
        "DotNetRuntimeFileName": name,
        "DotNetRuntimeDownloadUrl": url,
        "DotNetRuntimeSha512": digest,
        "DotNetRuntimeSize": size,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--snapshot-output", type=Path)
    mode.add_argument("--architecture", choices=ARCHES)
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    if args.snapshot_output and args.snapshot:
        parser.error("--snapshot must be used with --architecture")

    try:
        if args.snapshot_output:
            snapshot = resolve(ARCHES)
            args.snapshot_output.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        else:
            snapshot = (json.loads(args.snapshot.read_text(encoding="utf-8"))
                        if args.snapshot else resolve((args.architecture,)))
            # MSBuild Exec preserves each stdout line as one escaped item.
            for key, value in wix_definitions(snapshot, args.architecture).items():
                print(f"{key}={value}")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Could not resolve .NET 10 Windows setup prerequisite: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

