"""Fail the release build if a remediated native component regresses."""

import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

MINIMUMS = {
    "libxml2": "2.15.4",
    "libxml2-16": "2.15.4",
    "libpcap": "1.10.7",
    "c-ares": "1.34.9",
    "cups-libs": "2.4.20",
    "libx11": "1.8.14",
    "libxrender": "0.9.13",
    "libxtst": "1.2.6",
    "ncurses": "6.6",
    "libmount": "2.42.4",
    "libblkid": "2.42.4",
    "libuuid": "2.42.4",
    "libsmartcols": "2.42.4",
    "libfdisk": "2.42.4",
    "util-linux": "2.42.4",
    "libsystemd": "261.2",
    "systemd": "261.2",
    "acl": "2.4.0",
    "libacl": "2.4.0",
    "tiff": "4.7.2",
}
REQUIRED = {"libxml2", "libpcap", "c-ares"}
FORBIDDEN = ("libxml2-2.13", "libsndfile", "xdg-utils", "perl", "chromium", "google-chrome", "chrome")
BROWSER_BINARIES = (
    "chrome",
    "chrome-headless-shell",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "google-chrome-beta",
    "google-chrome-unstable",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def linkage_output(executable: str) -> str:
    """Check the loader's full dependency trace before running the native parser."""
    result = subprocess.run(
        [executable],
        env=dict(os.environ, LD_TRACE_LOADED_OBJECTS="1"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=15,
    )
    missing = re.findall(r"^\s*(\S+)[ \t]+=>[ \t]+not found[ \t]*$", result.stdout, re.MULTILINE)
    require(not missing, f"{executable}: unresolved shared objects: {', '.join(missing)}")
    require(result.returncode == 0, f"{executable}: loader trace exit {result.returncode}: {result.stdout.strip()}")
    return result.stdout


def version_output(executable: str) -> str:
    result = subprocess.run(
        [executable, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15
    )
    require(result.returncode == 0, f"{executable} cannot run: {result.stdout[-2000:]}")
    return result.stdout


def verify():
    require(importlib.util.find_spec("streamlit") is None, "Legacy Streamlit must not be installed in runtime")
    require("ID=wolfi" in Path("/etc/os-release").read_text().splitlines(), "Unexpected runtime distribution")
    packages = {}
    for block in Path("/lib/apk/db/installed").read_text().split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        if "P" in fields:
            packages[fields["P"]] = fields["V"]
    require(packages.keys() >= REQUIRED, "A required runtime library is missing")
    resolved_list = Path("/usr/share/pcap-hunter/wolfi-resolved-packages.txt")
    if resolved_list.is_file():
        pinned = {}
        for line in resolved_list.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            name, version = line.split(" ", 1)
            pinned[name] = version
        for name, version in packages.items():
            require(pinned.get(name) == version, f"{name} {version} is outside the pinned Wolfi snapshot")
    for name, minimum in MINIMUMS.items():
        if name in packages:
            comparison = subprocess.check_output(["apk", "version", "-t", packages[name], minimum], text=True).strip()
            require(comparison in {"=", ">"}, f"Unpatched {name}: {packages[name]} < {minimum}")
    for prefix in FORBIDDEN:
        require(
            not any(name == prefix or name.startswith(prefix + "-") for name in packages), f"Unexpected {prefix} code"
        )
    require(shutil.which("xdg-mail") is None, "Unexpected mail client helper")
    from PIL import features

    tiff = features.version("libtiff")
    require(tuple(map(int, tiff.split("."))) >= (4, 7, 2), f"Old bundled TIFF library: {tiff}")
    tools = {}
    linkage = {}
    for name, minimum in {"tshark": (5, 0, 0), "zeek": (9, 0, 1)}.items():
        executable = shutil.which(name)
        require(executable is not None, f"Missing runtime parser: {name}")
        linkage[name] = linkage_output(executable)
        text = version_output(executable)
        version = tuple(map(int, re.search(r"\b(\d+)\.(\d+)\.(\d+)", text).groups()))
        require(version >= minimum, f"Old {name}: {version}")
        tools[name] = ".".join(map(str, version))
    fields = subprocess.check_output(["tshark", "-G", "fields,frame."], text=True, timeout=20)
    process_fields = {line.split("\t")[0] for line in fields.splitlines()}
    require({"frame.process.name", "frame.darwin.process_info.pname"} <= process_fields, "Missing process name fields")
    require(
        "--discard-process-info" in subprocess.check_output(["editcap", "--help"], text=True, timeout=20),
        "Missing editcap process metadata removal",
    )
    require(importlib.util.find_spec("kaleido") is None, "Kaleido must not be installed in runtime")
    require(
        "BROWSER_PATH" not in os.environ
        and not Path("/opt/chrome").exists()
        and all(shutil.which(name) is None for name in BROWSER_BINARIES),
        "Chrome or Chromium must not be installed in runtime",
    )
    linked = linkage["tshark"]
    require(
        bool(re.search(r"libxml2\.so\.16\s+=>\s+/usr/lib/libxml2\.so\.16", linked))
        and not re.search(r"libxml2\.so\.2(?:\s|$)", linked),
        "TShark must link the patched system XML library",
    )
    zeek_linked = linkage["zeek"]
    require(
        bool(re.search(r"libcares\.so\.2\s+=>\s+/usr/lib/libcares\.so\.2", zeek_linked)),
        "Zeek must use patched system c-ares instead of its older bundled copy",
    )
    return {
        "schema_version": 1,
        "tools": tools,
        "chart_renderer": "inline SVG",
        "pillow_libtiff": tiff,
        "packages": {name: packages[name] for name in MINIMUMS if name in packages},
        "removed_component_families": list(FORBIDDEN),
        "tshark_xml_abi": "libxml2.so.16",
    }


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
