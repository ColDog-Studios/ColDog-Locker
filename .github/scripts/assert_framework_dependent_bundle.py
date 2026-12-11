#!/usr/bin/env python3
"""Check Unix single-file package entry points before shipping them."""
import json
from pathlib import Path
import struct
import sys

# .NET HostModel's v6 bundle marker and manifest:
# https://github.com/dotnet/runtime/tree/v10.0.16/src/installer/managed/Microsoft.NET.HostModel/Bundle
MARKER = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
RUNTIME_FILES = {
    "libcoreclr", "libclrjit", "libhostfxr", "libhostpolicy", "System.Private.CoreLib",
}


def read_string(data, offset):
    length = 0
    for shift in range(0, 35, 7):
        byte = data[offset]
        offset += 1
        length |= (byte & 127) << shift
        if byte < 128:
            end = offset + length
            if end > len(data):
                raise ValueError("truncated bundle string")
            return data[offset:end].decode("utf-8"), end
    raise ValueError("invalid bundle string length")


def is_runtime_file(name):
    return Path(name).stem in RUNTIME_FILES


def check_bundle(path):
    data = path.read_bytes()
    marker = data.find(MARKER)
    if marker < 8:
        raise ValueError("missing .NET bundle marker")
    header, = struct.unpack_from("<q", data, marker - 8)
    if not marker < header < len(data):
        raise ValueError("missing .NET bundle manifest")
    major, minor, count = struct.unpack_from("<IIi", data, header)
    if (major, minor) != (6, 0) or count <= 0:
        raise ValueError(f"unsupported .NET bundle format {major}.{minor}")
    _, offset = read_string(data, header + 12)
    _, _, config_offset, config_size, _ = struct.unpack_from("<qqqqQ", data, offset)
    if not config_size or not 0 < config_offset < config_offset + config_size <= header:
        raise ValueError("missing embedded runtime configuration")
    config = json.loads(data[config_offset:config_offset + config_size])["runtimeOptions"]
    frameworks = config.get("frameworks", [])
    if "framework" in config:
        frameworks = [*frameworks, config["framework"]]
    if "includedFrameworks" in config or not any(
        framework["name"] == "Microsoft.NETCore.App" for framework in frameworks
    ):
        raise ValueError("bundle must require the external Microsoft.NETCore.App framework")

    offset += 40
    for _ in range(count):
        _, _, _, _ = struct.unpack_from("<qqqB", data, offset)
        name, offset = read_string(data, offset + 25)
        if is_runtime_file(name):
            raise ValueError(f"bundled .NET runtime file: {name}")
    for file in path.parent.rglob("*"):
        if file.is_file() and is_runtime_file(file.name):
            raise ValueError(f"side-by-side .NET runtime file: {file.name}")


def main():
    for argument in sys.argv[1:]:
        path = Path(argument)
        try:
            check_bundle(path)
        except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error) as error:
            raise SystemExit(f"{path}: {error}") from error
        print(f"Framework-dependent .NET bundle: {path}")


if __name__ == "__main__":
    main()
