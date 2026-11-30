"""Run the upload parsing phase with a clean environment and no network."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import signal
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

from app import config as C
from app.contracts.analysis import Ja3Evidence
from app.contracts.blobs import decode_blob, encode_blob, normalize_json
from app.pipeline.ja3 import derive_ja3_evidence
from app.pipeline.progress import WARNING_JOB_DEADLINE, CallbackProgress, JobDeadline, Progress
from app.pipeline.runner import (
    PipelineOptions,
    PipelineResult,
    _carved_run_retention_seconds,
    _prune_stale_run_dirs,
    run_pipeline,
)
from app.pipeline.yara_scan import scan_carved_files
from app.services.job_container import Docker, bind_job_mounts, container_spec, job_container, read_job_result
from app.services.paths import DataPaths

# The stored features can exceed 32 MiB at the supported default packet limit.
MAX_CAPTURE_RESULT = 256 * 1024**2
PARSER_OPTIONS = (
    "do_pyshark",
    "do_zeek",
    "do_carve",
    "do_yara",
    "pre_count",
    "pyshark_packet_limit",
    "detection_profile",
)
CAPTURE_FIELDS = frozenset(
    {
        "packet_count",
        "duration_seconds",
        "stages_run",
        "warnings",
        "mitre_techniques",
        "attack_mapping",
        "dns_analysis",
        "tls_analysis",
        "beacon_df_records",
        "http_analysis",
        "notice_analysis",
        "zeek_file_hashes",
        "features",
        "carved_items",
        "zeek_tables",
    }
)
POLL_SECONDS = 0.2
STAGING_PREFIX = "pcap-hunter-capture-"
logger = logging.getLogger(__name__)


def capture_execution() -> str:
    """Select a parser once per job from operator settings."""
    mode = os.environ.get("PCAP_HUNTER_CAPTURE_EXECUTION", "container")
    if mode not in {"container", "in-process"}:
        raise ValueError("PCAP_HUNTER_CAPTURE_EXECUTION must be container or in-process")
    return mode


def _capture_source(path: str, roots: tuple[Path, ...]) -> Path:
    capture = Path(path).resolve(strict=True)
    if (
        capture.suffix.lower() not in {".pcap", ".pcapng"}
        or not any(capture.is_relative_to(root.resolve()) for root in roots)
        or not capture.is_file()
    ):
        raise ValueError("Invalid job capture")
    return capture


def _daemon_source(docker: Docker, mount: dict, staging: Path, volume: str | None) -> None:
    if volume:
        location = docker.json("GET", "/volumes/" + quote(volume, safe=""))["Mountpoint"]
        mount["Source"] = str(Path(location) / Path(mount["Source"]).relative_to(staging.resolve()))


def _prune_abandoned_staging(staging: Path, deadline: JobDeadline) -> None:
    # A crashed worker can leave a snapshot behind. Allow the full execution
    # budget plus grace for cleanup, and only consider our own temp directories.
    cutoff = time.time() - max(C.JOB_DEADLINE_SECONDS, deadline.remaining_seconds()) - 60
    for entry in staging.glob(STAGING_PREFIX + "*"):
        try:
            if not entry.is_symlink() and entry.is_dir() and entry.stat().st_mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
        except FileNotFoundError:
            continue  # Another worker cleaned it up.


def _restore_carves(items: list[dict], output: Path, paths: DataPaths) -> list[dict]:
    if len(items) > C.CARVE_MAX_FILES:
        raise ValueError("Invalid parser result")
    if not items:
        return []
    paths.carved.mkdir(parents=True, exist_ok=True)
    restored = {}
    total = 0
    with tempfile.TemporaryDirectory(prefix=".collect-", dir=paths.carved) as temporary:
        staged = Path(temporary)
        destination = paths.carved / ("container_" + uuid4().hex)
        for item in items:
            digest = item["sha256"]
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("Invalid parser result")
            if digest in restored:
                continue
            name = digest + ".carved.gz"
            raw = read_job_result(output / name, C.CARVE_MAX_FILE_BYTES + 1024**2)
            if raw is None:
                raise ValueError("Parser did not produce a carved file")
            total += len(raw)
            if total > C.CARVE_MAX_TOTAL_BYTES + 16 * 1024**2:
                raise ValueError("Carved results exceed the stored size limit")
            file = staged / name
            file.write_bytes(raw)
            file.chmod(0o400)
            restored[digest] = str(destination / name)
        staged.rename(destination)
    return [dict(item, path=restored[item["sha256"]]) for item in items]


def _stage_rules(source: Path, destination: Path) -> None:
    """Stage only regular .yar/.yara files contained in the configured rule root."""
    root = source.resolve()
    total = 0
    for rule in root.rglob("*"):
        if rule.suffix not in {".yar", ".yara"} or rule.is_symlink() or not rule.is_file():
            continue
        contents = read_job_result(rule, 4 * 1024**2)
        if contents is None:
            continue
        total += len(contents)
        if total > 32 * 1024**2:
            raise ValueError("YARA rules exceed the staging limit")
        target = destination / rule.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(contents)
        target.chmod(0o444)


def _restore_yara_paths(yara: dict | None, items: list[dict]) -> dict | None:
    if yara is None:
        return None
    paths = {item["sha256"]: item["path"] for item in items}
    for row in yara["results"]:
        row["file_path"] = paths.get(row.get("file_hash"), "")
        for match in row["matches"]:
            match["file_path"] = paths.get(match.get("file_hash"), "")
    return yara


def run_capture_job(
    pcap_path: str,
    case_id: str,
    options: PipelineOptions,
    progress: Progress,
    *,
    roots: tuple[Path, ...] | None = None,
    staging: Path | None = None,
    rules_directory: str = "",
    heartbeat: Callable[[], bool] | None = None,
) -> tuple[PipelineResult, Ja3Evidence, dict | None]:
    """Run a capture parser container and reconstruct the bounded JSON result."""
    paths = DataPaths.resolve()
    if roots is None:
        roots = (paths.uploads, paths.root, *C.ALLOWED_PCAP_DIRS[1:])
    source = _capture_source(pcap_path, roots)
    deadline = options.deadline or JobDeadline.after(C.JOB_DEADLINE_SECONDS)
    phase = progress.start_phase("Isolated capture parsing")
    partial = PipelineResult(case_id=case_id, warnings=[WARNING_JOB_DEADLINE]), Ja3Evidence([], {}, "unavailable"), None
    if deadline.expired():
        phase.done("Skipped: job deadline reached")
        return partial

    socket_path = os.environ.get("PCAP_HUNTER_DOCKER_SOCKET")
    docker = Docker(socket_path) if socket_path else Docker()
    image = docker.json("GET", "/images/" + quote(os.environ["PCAP_HUNTER_JOB_IMAGE"], safe="") + "/json")
    platform = "linux/" + image["Architecture"]
    if image["Os"] != "linux" or platform not in {"linux/amd64", "linux/arm64"}:
        raise ValueError("Unsupported job image platform")
    info = docker.json("GET", "/info")
    if not any(s.startswith("name=seccomp,") and "unconfined" not in s for s in info["SecurityOptions"]):
        raise ValueError("Docker's default seccomp policy is required")

    staging = staging or Path(os.environ["PCAP_HUNTER_JOB_STAGING"])
    input_staging = Path(os.environ.get("PCAP_HUNTER_JOB_INPUT_STAGING") or staging)
    result_volume = os.environ.get("PCAP_HUNTER_JOB_STAGING_VOLUME")
    input_volume = os.environ.get("PCAP_HUNTER_JOB_INPUT_STAGING_VOLUME") or (
        result_volume if input_staging == staging else None
    )
    _prune_abandoned_staging(input_staging, deadline)
    if input_staging != staging:
        _prune_abandoned_staging(staging, deadline)
    with (
        tempfile.TemporaryDirectory(prefix=STAGING_PREFIX, dir=input_staging) as input_dir,
        tempfile.TemporaryDirectory(prefix=STAGING_PREFIX, dir=staging) as result_dir,
    ):
        uploads = Path(input_dir)
        output = Path(result_dir) / "results"
        output.mkdir()
        capture = uploads / ("capture" + source.suffix.lower())
        with source.open("rb") as incoming, capture.open("wb") as copied:
            while not deadline.expired():
                block = incoming.read(1024**2)
                if not block:
                    break
                copied.write(block)
        if deadline.expired():
            phase.done("Stopped: job deadline reached")
            return partial
        capture.chmod(0o444)
        if options.do_carve and options.do_yara:
            _stage_rules(Path(rules_directory) if rules_directory.strip() else paths.yara_rules, output / "rules")
        if deadline.expired():
            phase.done("Stopped: job deadline reached")
            return partial
        # Bind only this leaf. The private parent prevents access by other host users.
        output.chmod(0o733)
        mounts = bind_job_mounts(capture, uploads, output)
        _daemon_source(docker, mounts[0], input_staging, input_volume)
        _daemon_source(docker, mounts[1], staging, result_volume)
        spec = container_spec(
            image["Id"],
            entrypoint=["python", "-m", "app.services.capture_job"],
            command=[
                mounts[0]["Target"],
                case_id,
                json.dumps({key: getattr(options, key) for key in PARSER_OPTIONS}),
                str(deadline.remaining_seconds()),
                "--custom-rules" if rules_directory.strip() else "--default-rules",
            ],
            mounts=mounts,
        )
        with job_container(docker, spec, name="ph-upload-" + uuid4().hex, platform=platform) as container:
            if not deadline.expired():
                docker.request("POST", f"/containers/{container}/start")
            next_heartbeat = time.monotonic()
            while not deadline.expired():
                if heartbeat is not None and time.monotonic() >= next_heartbeat:
                    if not heartbeat():
                        raise RuntimeError("Isolated parser lost its job lease")
                    next_heartbeat = time.monotonic() + 5
                state = docker.json("GET", f"/containers/{container}/json")["State"]
                if deadline.expired():
                    break
                if not state["Running"]:
                    if state["ExitCode"]:
                        raise RuntimeError("Isolated capture parser failed")
                    break
                time.sleep(min(POLL_SECONDS, deadline.remaining_seconds()))
        raw = read_job_result(output / "result.json", MAX_CAPTURE_RESULT)
        if raw is None and deadline.expired():
            checkpoint = read_job_result(output / "packet-count.json", 32)
            if checkpoint is not None:
                count = json.loads(checkpoint)
                if type(count) is not int or count < 0:
                    raise ValueError("Invalid packet count checkpoint")
                partial[0].packet_count = count
                partial[0].stages_run.append("pcap_count")
            phase.done("Stopped: job deadline reached")
            return partial
        if raw is None:
            raise ValueError("Isolated capture parser did not produce a result")
        if not raw.startswith(b"{"):
            raise ValueError("Invalid parser result encoding")
        data = decode_blob("job_result", raw)
        fields = data["result"]
        if fields.keys() != CAPTURE_FIELDS:
            raise ValueError("Invalid parser result fields")
        result = PipelineResult(case_id=case_id, **fields)
        if options.do_carve and (retention := _carved_run_retention_seconds()):
            _prune_stale_run_dirs(paths.carved, retention)
        result.carved_items = _restore_carves(result.carved_items, output, paths)
        phase.done("Offline parsing complete")
        return result, Ja3Evidence(**data["ja3"]), _restore_yara_paths(data["yara"], result.carved_items)


def _publish(output: Path, name: str, raw: bytes) -> None:
    temporary = output / (name + ".partial")
    temporary.write_bytes(raw)
    temporary.replace(output / name)


def _publish_result(output: Path, result: PipelineResult, ja3: Ja3Evidence, yara: dict | None) -> None:
    data = {key: value for key, value in result.to_dict().items() if key in CAPTURE_FIELDS}
    data.update(
        features=result.features,
        carved_items=[{key: value for key, value in item.items() if key != "path"} for item in result.carved_items],
        zeek_tables={
            name: json.loads(table.to_json(orient="records", date_format="iso"))
            for name, table in result.zeek_tables.items()
        },
    )
    raw = encode_blob("job_result", normalize_json({"result": data, "ja3": asdict(ja3), "yara": yara}))
    if len(raw) > MAX_CAPTURE_RESULT:
        raise ValueError("Complete parser result exceeds the result limit")
    _publish(output, "result.json", raw)


def main() -> None:
    """Container entry point: write one bounded result via atomic rename."""
    parser = argparse.ArgumentParser()
    parser.add_argument("capture")
    parser.add_argument("case_id")
    parser.add_argument("options")
    parser.add_argument("budget", type=float)
    parser.add_argument("--custom-rules", dest="custom_rules", action="store_true")
    parser.add_argument("--default-rules", dest="custom_rules", action="store_false")
    args = parser.parse_args()
    # Backstop if the worker controlling the Docker API dies.
    signal.setitimer(signal.ITIMER_REAL, max(0.001, args.budget + 15))
    for name in ("tmp", "home", "work"):
        Path("/job", name).mkdir(exist_ok=True)
    options = PipelineOptions(
        **json.loads(args.options), osint_enabled=False, llm_enabled=False, deadline=JobDeadline.after(args.budget)
    )
    output = Path("/job/results")
    result = run_pipeline(
        args.capture,
        args.case_id,
        options,
        CallbackProgress(lambda event: None),
        packet_count_checkpoint=lambda count: _publish(output, "packet-count.json", json.dumps(count).encode()),
    )
    for item in result.carved_items:
        source = Path(item["path"])
        destination = output / source.name
        if not destination.exists():
            shutil.copyfile(source, destination)
    yara = None
    ja3 = derive_ja3_evidence(result.zeek_log_paths)
    if options.do_yara and result.carved_items and not options.deadline.expired():
        _publish_result(output, result, ja3, None)
        rule_sources = [str(output / "rules")]
        if not args.custom_rules:
            rule_sources.insert(0, "/app/app/data/yara")
        try:
            yara = scan_carved_files(result.carved_items, rules_dirs=rule_sources, deadline=options.deadline)
            result.warnings.extend(warning for warning in yara["warnings"] if warning not in result.warnings)
            result.stages_run.append("yara_scan")
        except Exception:
            logger.exception("Isolated YARA scan failed")
            result.warnings.append("yara_failed")
    else:
        result.stages_run.append("yara_scan_skipped")
    _publish_result(output, result, ja3, yara)


if __name__ == "__main__":
    main()
