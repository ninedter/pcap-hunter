"""Associate capture-host process annotations with exact frames from the packet pass."""

from __future__ import annotations

import functools
import os
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from typing import cast

from app.security.parser_exec import parser_command

NATIVE = "frame.process"
DARWIN = "frame.darwin.process_info"
MAX_MARKED_FRAMES = 8192
MAX_FLOW_PROCESSES = 32
MAX_PROCESS_FRAMES = 128
_MAX_XML_BYTES = 64 * 1024 * 1024


ENCAP = "frame.encap_type"  # Empty on records that carry no packet, such as a numbered Custom Block.
_PROBED = (NATIVE, DARWIN, ENCAP)

# Both queries load every dissector before printing, so start-up dominates and the prefix query costs
# nearly as much as the full listing (TShark 5.0 here: 0.10 s against 0.14 s). Giving it less time than
# the full listing would only reject hosts the full listing accepts; 15 s leaves a loaded host or an
# emulated container about a hundred times the native cost.
_PROBE_SECONDS = 15
# A probe that failed is not asked again for this long, so one parse (which probes twice) and the parses
# right after it do not each wait out both timeouts; a host that recovers is asked again later.
_FAILED_PROBE_SECONDS = 300
_PROBE_LIMIT = 8
# Per (binary, mtime): the fields a probe found, which stand for good, or when its probe last failed. A
# failure never replaces or evicts a success, so an overlapping probe that fails later cannot hide fields
# another one found, however many other binaries fail meanwhile.
_PROBES: dict[tuple[str, int], frozenset[str] | float] = {}
_PROBES_LOCK = threading.Lock()


@functools.lru_cache(maxsize=8)
def _frame_fields(binary: str, modified: int) -> frozenset[str]:
    """The probed ``frame.*`` fields this TShark registers.

    TShark 4.2 rejects the ``fields,frame.`` prefix form, so the whole registry is listed instead. A slow
    prefix query also falls through to the full listing.
    """
    for query in ("fields,frame.", "fields"):
        argv, env = parser_command([binary, "-G", query])
        try:
            result = subprocess.run(
                argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=_PROBE_SECONDS, check=True
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            continue
        found: set[str] = set()
        for line in result.stdout.decode("utf-8", "replace").splitlines():
            found.update(part for part in line.split("\t")[:3] if part in _PROBED)
        return frozenset(found)
    raise subprocess.SubprocessError("TShark did not list its fields")


def _remember(key: tuple[str, int], outcome: frozenset[str] | float) -> None:
    """Record ``outcome`` for ``key``, keeping at most ``_PROBE_LIMIT`` entries. Hold the lock.

    A failure never replaces or evicts a success: room is made by dropping the oldest failure, and a
    failure that finds the table full of successes is not remembered.
    """
    failed = isinstance(outcome, float)
    if failed and isinstance(_PROBES.get(key), frozenset):
        return
    now = time.monotonic()
    for stale in [k for k, v in _PROBES.items() if isinstance(v, float) and now - v >= _FAILED_PROBE_SECONDS]:
        del _PROBES[stale]
    _PROBES.pop(key, None)
    while len(_PROBES) >= _PROBE_LIMIT:
        oldest_failure = next((k for k, v in _PROBES.items() if isinstance(v, float)), None)
        if oldest_failure is None and failed:
            return
        del _PROBES[oldest_failure if oldest_failure is not None else next(iter(_PROBES))]
    _PROBES[key] = outcome


def _known_fields(binary: str) -> frozenset[str]:
    """``_frame_fields`` for the installed ``binary``, remembering a failure for a short while."""
    key = (binary, os.stat(binary).st_mtime_ns)
    with _PROBES_LOCK:
        known = _PROBES.get(key)
        if isinstance(known, frozenset):
            return known
        if known is not None and time.monotonic() - known < _FAILED_PROBE_SECONDS:
            raise subprocess.SubprocessError("TShark did not list its fields recently")
    try:
        fields = _frame_fields(*key)
    except subprocess.SubprocessError:
        with _PROBES_LOCK:
            # An overlapping probe of the same binary may have succeeded meanwhile; its fields stand.
            _remember(key, time.monotonic())
        raise
    with _PROBES_LOCK:
        _remember(key, fields)
    return fields


def frame_fields(binary: str) -> frozenset[str]:
    """The probed ``frame.*`` fields ``binary`` registers, or none when it cannot be asked."""
    try:
        return _known_fields(binary)
    except (OSError, subprocess.SubprocessError):
        return frozenset()


def process_markers(binary: str, capture: str) -> tuple[tuple[str, ...], str]:
    try:
        with open(capture, "rb") as source:
            magic = source.read(4)
            if magic in (
                bytes.fromhex("d4c3b2a1"),
                bytes.fromhex("a1b2c3d4"),
                bytes.fromhex("4d3cb2a1"),
                bytes.fromhex("a1b23c4d"),
            ):
                return (), "unannotated_format"
            if magic != b"\x0a\x0d\x0d\x0a":
                return (), "unsupported"
        known = _known_fields(binary)
    except (OSError, subprocess.SubprocessError):
        return (), "unsupported"
    fields = tuple(name for name in (NATIVE, DARWIN) if name in known)
    if NATIVE in fields:
        return fields, "available"
    return fields, "darwin_only" if DARWIN in fields else "unsupported"


def _number(value: str | None) -> int | None:
    if not value or not value.isascii() or not value.isdecimal() or len(value) > 10:
        return None
    number = int(value)
    return number if 0 <= number <= 0xFFFFFFFF else None


def _value(tree: ET.Element, name: str) -> str | None:
    node = tree.find(f"field[@name='{name}']")
    return node.get("show") if node is not None else None


def _candidate(tree: ET.Element, prefix: str, pid_field: str, name_field: str, role: str) -> tuple | None:
    pid = _number(_value(tree, prefix + pid_field)) or None
    name = _value(tree, prefix + name_field)
    if name and (len(name) > 256 or not name.isprintable()):
        name = None
    if pid is None and not name:
        return None
    started = _value(tree, NATIVE + ".start_time") if prefix == NATIVE else None
    return role, pid, name, started if started and len(started) <= 96 else None


def _record_packet(packet: ET.Element, targets: dict[int, dict | None], summary: dict) -> None:
    frame = packet.find("proto[@name='frame']")
    if frame is None:
        return
    number = _number(_value(frame, "frame.number"))
    if number is None or number not in targets:
        return
    flow = targets.pop(number)
    section = _number(_value(frame, "frame.section_number"))
    interface = _number(_value(frame, "frame.interface_id"))
    candidates = set()
    for tree in frame.findall("field"):
        prefix = tree.get("name")
        if prefix == NATIVE:
            candidates.add(_candidate(tree, NATIVE, ".pid", ".name", "native"))
        elif prefix == DARWIN:
            candidates.add(_candidate(tree, DARWIN, ".pid", ".pname", "darwin"))
            candidates.add(_candidate(tree, DARWIN, ".epid", ".epname", "darwin_effective"))
    identities = {c for c in candidates if c is not None}
    overflow = frame.find(".//field[@name='frame.process.too_many']") is not None
    if overflow:
        summary["partial"] = True
    # Certify individual frames before the per-flow and per-process retention caps.
    single_native = (
        not overflow
        and len(frame.findall(f"field[@name='{NATIVE}']")) == 1
        and frame.find(f"field[@name='{DARWIN}']") is None
    )
    if identities:
        summary["identified_frames"] += 1
    if len(identities) > 1:
        summary["multiple_frames"] += 1
    if flow is None:
        return
    for role, pid, name, started in sorted(identities, key=lambda c: (c[0], c[1] or 0, c[2] or "", c[3] or "")):
        identity = dict(role=role, pid=pid, name=name, start_time=started, section=section, interface=interface)
        rows = flow.setdefault("processes", [])
        row = next((r for r in rows if all(r[k] == v for k, v in identity.items())), None)
        if row is None:
            if len(rows) >= MAX_FLOW_PROCESSES:
                summary["partial"] = True
                flow["processes_truncated"] = True
                continue
            row = {**identity, "count": 0, "frames": [], "single_frames": []}
            rows.append(row)
        row["count"] += 1
        if len(row["frames"]) < MAX_PROCESS_FRAMES:
            row["frames"].append(number)
            if single_native:
                row["single_frames"].append(number)


def read_processes(
    binary: str,
    capture: str,
    fields: tuple[str, ...],
    targets: dict[int, dict | None],
    summary: dict,
    deadline: float,
    should_skip: Callable[[], bool],
) -> None:
    """Stream grouped PDML only for an annotated window. Raw metadata never leaves the pipe."""
    remaining = deadline - time.monotonic()
    if remaining <= 0 or should_skip():
        summary["partial"] = True
        return
    argv, env = parser_command(
        [binary, "-n", "-r", capture, "-c", str(max(targets)), "-Y", " || ".join(fields), "-T", "pdml", "-J", "frame"]
    )
    env["TZ"] = "UTC"
    try:
        with subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            timer = threading.Timer(remaining, proc.kill)
            timer.daemon = True
            timer.start()
            try:
                assert proc.stdout is not None
                xml: ET.XMLPullParser[ET.Element] = ET.XMLPullParser(("start", "end"))
                root = None
                size = 0
                while chunk := proc.stdout.read(65536):
                    size += len(chunk)
                    if size > _MAX_XML_BYTES or should_skip():
                        summary["partial"] = True
                        return
                    xml.feed(chunk)
                    # Only start/end events were subscribed, so every event carries an Element.
                    for event, elem in cast("Iterator[tuple[str, ET.Element]]", xml.read_events()):
                        if root is None:
                            root = elem
                        if event == "end" and elem.tag == "packet":
                            _record_packet(elem, targets, summary)
                            root.remove(elem)
                xml.close()
                if proc.wait() or targets:
                    summary["partial"] = True
            finally:
                timer.cancel()
                if proc.poll() is None:
                    proc.kill()
    except (OSError, subprocess.SubprocessError, ET.ParseError):
        summary["partial"] = True
