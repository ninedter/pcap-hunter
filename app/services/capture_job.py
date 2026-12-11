"""Run the upload parsing phase with a clean environment and no network."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import logging
import os
import re
import shutil
import signal
import stat
import tempfile
import time
import zlib
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

from app import config as C
from app.contracts.analysis import CaptureInput, Ja3Evidence
from app.contracts.blobs import encode_blob
from app.contracts.perf import perf_block
from app.pipeline.carve import WRAPPED_CARVE_HEADER
from app.pipeline.ja3 import derive_ja3_evidence
from app.pipeline.progress import WARNING_JOB_DEADLINE, CallbackProgress, JobDeadline, Progress
from app.pipeline.runner import (
    PipelineOptions,
    PipelineResult,
    _carved_run_retention_seconds,
    _prune_stale_run_dirs,
    resolve_packet_limit,
    run_pipeline,
)
from app.pipeline.yara_scan import scan_carved_files, scan_was_truncated
from app.security.capture_guard import docker_socket_present, guard_worker_parser_commands, validate_socket_free_host
from app.services.capture_transfer import (
    DEFAULT_LIMITS,
    RESULT_FIELDS,
    ParserProgressReader,
    ParserProgressWriter,
    TransferLimits,
    decode_checkpoint,
    publish,
    restore_yara_paths,
    valid_packet_count,
    warn_dropped_rows,
)
from app.services.job_container import (
    Docker,
    DockerError,
    DockerUnavailable,
    bind_job_mounts,
    container_spec,
    job_container,
    open_job_result,
    read_job_result,
)
from app.services.paths import DataPaths
from app.services.upload_attempts import PREFIX, UploadStaging

PARSER_OPTIONS = (
    "do_pyshark",
    "do_zeek",
    "do_carve",
    "do_yara",
    "pre_count",
    "pyshark_packet_limit",
    "detection_profile",
)
POLL_SECONDS = 0.2
PARSE_CHECKPOINTS = {"pyshark_pass": "pyshark-pass.json", "zeek": "zeek-parse.json"}
RESULT_CANDIDATES = ("result.json", "parsed.json", *PARSE_CHECKPOINTS.values(), "packet-count.json")
logger = logging.getLogger(__name__)


class CaptureConfigurationError(ValueError):
    """An operator-facing configuration error safe to store in the job."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            f"{detail} For host development, set PCAP_HUNTER_CAPTURE_EXECUTION=in-process. "
            "On Linux, in-process parsing requires a socket-free environment."
        )


def capture_execution() -> str:
    """Select and validate a parser mode from the current operator settings."""
    return validate_capture_execution(os.environ.get("PCAP_HUNTER_CAPTURE_EXECUTION", "container"))


def validate_capture_execution(mode: str) -> str:
    """Recheck a trusted parser mode against this process's socket access."""
    if mode not in {"container", "in-process"}:
        raise ValueError("PCAP_HUNTER_CAPTURE_EXECUTION must be container or in-process")
    if mode == "in-process":
        validate_socket_free_host(allow_host_socket=True)
    else:
        # Retain configured socket paths and the service marker even if a
        # long-running service is later reconfigured for host parsing.
        docker_socket_present()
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


@contextmanager
def _open_capture(source: Path):
    """Open the approved absolute path without following a replaced component."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(source.anchor, directory_flags)
    try:
        for part in source.parts[1:-1]:
            following = os.open(part, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = following
        fd = os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as capture:
        if not stat.S_ISREG(os.fstat(capture.fileno()).st_mode):
            raise ValueError("Job capture is not a regular file")
        yield capture


def _copy_snapshot(source: Path, target: Path, deadline: JobDeadline) -> CaptureInput | None:
    digest = hashlib.sha256()
    size = 0
    with _open_capture(source) as incoming, target.open("xb") as copied:
        while not deadline.expired():
            block = incoming.read(1024**2)
            if not block:
                return CaptureInput(digest.hexdigest(), size)
            copied.write(block)
            digest.update(block)
            size += len(block)
    return None


def _volume_root(docker: Docker, setting: str) -> Path | None:
    if not (volume := os.environ.get(setting)):
        return None
    try:
        info = docker.json("GET", "/volumes/" + quote(volume, safe=""))
    except DockerError as exc:
        raise CaptureConfigurationError(f"Set {setting} to an existing Docker staging volume.") from exc
    location = info.get("Mountpoint") if isinstance(info, dict) else None
    if not isinstance(location, str) or not Path(location).is_absolute():
        raise CaptureConfigurationError(f"Set {setting} to a Docker staging volume with a valid mountpoint.")
    return Path(location)


def _docker() -> Docker:
    socket_path = os.environ.get("PCAP_HUNTER_DOCKER_SOCKET")
    return Docker(socket_path) if socket_path else Docker()


def _parser_image(docker: Docker, image: str) -> tuple[str, str]:
    try:
        inspected = docker.json("GET", "/images/" + quote(image, safe="") + "/json")
        info = docker.json("GET", "/info")
    except DockerUnavailable as exc:
        raise CaptureConfigurationError(
            "Cannot reach Docker for isolated parsing. Check PCAP_HUNTER_DOCKER_SOCKET and Docker access."
        ) from exc
    except DockerError as exc:
        raise CaptureConfigurationError(
            "Check Docker access and set PCAP_HUNTER_JOB_IMAGE to a trusted local PCAP Hunter runtime image."
        ) from exc
    image_id = inspected.get("Id") if isinstance(inspected, dict) else None
    architecture = inspected.get("Architecture") if isinstance(inspected, dict) else None
    if (
        not isinstance(image_id, str)
        or not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)
        or inspected.get("Os") != "linux"
        or architecture not in ("amd64", "arm64")
    ):
        raise CaptureConfigurationError("PCAP_HUNTER_JOB_IMAGE must resolve to a Linux amd64 or arm64 runtime image.")
    security = info.get("SecurityOptions") if isinstance(info, dict) else None
    if not isinstance(security, list) or not any(
        isinstance(option, str) and option.startswith("name=seccomp,") and "unconfined" not in option
        for option in security
    ):
        raise CaptureConfigurationError("Enable Docker's default seccomp profile for isolated parsing.")
    return image_id, f"linux/{architecture}"


def _staging_directory(value: str | Path | None, setting: str) -> Path:
    if value is not None and str(value).strip():
        directory = Path(value)
        if directory.is_dir() and os.access(directory, os.W_OK | os.X_OK):
            return directory
    raise CaptureConfigurationError(f"Set {setting} to an existing, writable private staging directory.")


def _upload_staging(staging: Path) -> UploadStaging:
    return UploadStaging(Path(os.environ.get("PCAP_HUNTER_JOB_INPUT_STAGING") or staging), staging)


def recover_upload_containers() -> None:
    """Reconcile previous attempts on service startup when staging is configured."""
    if staging := os.environ.get("PCAP_HUNTER_JOB_STAGING"):
        _upload_staging(Path(staging)).reconcile(_docker())


def _restore_carves(items: list[dict], output: Path, paths: DataPaths) -> list[dict]:
    if len(items) > C.CARVE_MAX_FILES:
        raise ValueError("Invalid parser result")
    if not items:
        return []
    paths.carved.mkdir(parents=True, exist_ok=True)
    restored = {}
    missing = set()
    stored_left = C.CARVE_MAX_TOTAL_BYTES + 16 * 1024**2
    decoded_left = C.CARVE_MAX_TOTAL_BYTES
    with tempfile.TemporaryDirectory(prefix=".collect-", dir=paths.carved) as temporary:
        staged = Path(temporary)
        destination = paths.carved / ("container_" + uuid4().hex)
        for item in items:
            digest = item["sha256"]
            if not re.fullmatch(r"[0-9a-f]{64}", digest) or digest in restored or digest in missing:
                continue
            name = digest + ".carved.gz"
            try:
                raw = read_job_result(output / name, min(C.CARVE_MAX_FILE_BYTES + 1024**2, stored_left))
                if raw is None:
                    raise ValueError("Missing carved artifact")
                stored_left -= len(raw)
                if not raw.startswith(WRAPPED_CARVE_HEADER + b"\x1f\x8b"):
                    raise ValueError("Invalid carved artifact wrapper")
                source = io.BytesIO(raw)
                source.seek(len(WRAPPED_CARVE_HEADER))
                sha256 = hashlib.sha256()
                size = 0
                with gzip.GzipFile(fileobj=source, mode="rb") as wrapped:
                    while True:
                        limit = min(C.CARVE_MAX_FILE_BYTES - size, decoded_left)
                        chunk = wrapped.read1(min(64 * 1024, limit + 1))
                        if not chunk:
                            break
                        size += len(chunk)
                        decoded_left = max(0, decoded_left - len(chunk))
                        if len(chunk) > limit:
                            raise ValueError("Decoded carve exceeds the byte budget")
                        sha256.update(chunk)
                if sha256.hexdigest() != digest:
                    raise ValueError("Carved artifact digest mismatch")
            except (ValueError, OSError, EOFError, zlib.error):
                missing.add(digest)
                continue
            file = staged / name
            file.write_bytes(raw)
            file.chmod(0o400)
            restored[digest] = str(destination / name)
        if restored:
            staged.rename(destination)
    return [dict(item, path=restored[item["sha256"]]) for item in items if item["sha256"] in restored]


def _stage_rules(source: Path, destination: Path, *, required: bool = False) -> tuple[bool, str | None]:
    """Stage a bounded rule tree, including non-.yar include dependencies."""
    root = source.resolve()
    total = 0
    hashes = {}
    complete = root.is_dir() or (not root.exists() and not required)
    for index, rule in enumerate(root.rglob("*")):
        if index >= 4096:
            complete = False
            break
        if rule.is_symlink():
            complete = False
            continue
        if not rule.is_file():
            continue
        relative = rule.relative_to(root)
        try:
            with _open_capture(rule) as incoming:
                contents = incoming.read(4 * 1024**2 + 1)
            if len(contents) > 4 * 1024**2 or total + len(contents) > 32 * 1024**2:
                raise ValueError("YARA file exceeds the staging budget")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(contents)
            target.chmod(0o444)
            total += len(contents)
            hashes[relative.as_posix()] = hashlib.sha256(contents).hexdigest()
        except (ValueError, OSError):
            complete = False
            logger.warning("Could not stage YARA input %s", relative)
    fingerprint = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest() if hashes else None
    return complete, fingerprint


def _collect_parser_result(files, limits: TransferLimits = DEFAULT_LIMITS):
    def decode(name, limit, retained_bytes=0):
        source = files.get(name)
        if source is None:
            return None, 0, 0
        try:
            raw = source.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("Isolated parser result exceeds its byte budget")
            if name == "packet-count.json":
                value = json.loads(raw)
                if not valid_packet_count(value):
                    raise ValueError("Invalid packet count checkpoint")
                return value, len(raw), 0
            value, heap = decode_checkpoint(raw, limits=limits, retained_bytes=retained_bytes)
            return value, len(raw), heap
        except (OSError, ValueError, RecursionError):
            logger.warning("Ignoring an invalid isolated parser checkpoint")
            return None, 0, 0

    for name in ("result.json", "parsed.json"):
        value, _, _ = decode(name, limits.max_bytes)
        if value is not None:
            return value, name

    packet, used, heap = decode(PARSE_CHECKPOINTS["pyshark_pass"], limits.max_bytes)
    zeek, _, _ = decode(PARSE_CHECKPOINTS["zeek"], limits.max_bytes - used, heap)
    if packet is not None and zeek is not None:
        fields, _, _ = packet
        zeek_fields, ja3, _ = zeek
        fields["packet_count"] = max(fields["packet_count"], zeek_fields["packet_count"])
        fields["duration_seconds"] = max(fields["duration_seconds"], zeek_fields["duration_seconds"])
        fields["stages_run"] = list(dict.fromkeys(fields["stages_run"] + zeek_fields["stages_run"]))
        for warning in zeek_fields["warnings"]:
            if warning.startswith("parser_invalid_rows_dropped:"):
                warn_dropped_rows(fields["warnings"], int(warning.split(":", 1)[1]))
            elif warning not in fields["warnings"]:
                fields["warnings"].append(warning)
        fields["features"]["coverage"] = zeek_fields["features"].get("coverage", {})
        fields["zeek_tables"] = zeek_fields["zeek_tables"]
        packet_perf = (fields["capture_metrics"] or {}).get("perf", {})
        zeek_perf = (zeek_fields["capture_metrics"] or {}).get("perf", {})
        if packet_perf or zeek_perf:
            stages = zeek_perf.get("stages", {}) | packet_perf.get("stages", {})
            if "zeek" in zeek_perf.get("stages", {}):
                stages["zeek"] = zeek_perf["stages"]["zeek"]
            groups = packet_perf.get("parallel_groups", {}) | zeek_perf.get("parallel_groups", {})
            fields["capture_metrics"] = {"perf": perf_block(stages, groups)}
        return (fields, ja3, None), "parse stages"
    if packet is not None or zeek is not None:
        return packet or zeek, "parse stage"
    count, _, _ = decode("packet-count.json", 32)
    return count, "packet-count.json"


@dataclass
class ParserAttempt:
    docker: Docker
    image: str
    platform: str
    staging: UploadStaging
    attempt_id: str
    inputs: Path
    output: Path
    input_volume: Path | None
    output_volume: Path | None

    def container(self, capture: Path, module: str, command: list[str]):
        self.output.chmod(0o733)
        mounts = bind_job_mounts(capture, self.inputs, self.output)
        for mount, volume, local in zip(
            mounts,
            (self.input_volume, self.output_volume),
            (self.staging.input_root, self.staging.result_root),
            strict=True,
        ):
            if volume is not None:
                mount["Source"] = str(volume / Path(mount["Source"]).relative_to(local.resolve()))
        spec = container_spec(
            self.image,
            entrypoint=["python", "-m", module],
            command=[mounts[0]["Target"], *command],
            mounts=mounts,
            labels=self.staging.labels(self.attempt_id),
        )
        return job_container(self.docker, spec, name=PREFIX + self.attempt_id, platform=self.platform, reconcile=True)


@contextmanager
def parser_attempt(staging: Path | None = None):
    """Lease the input and result volumes until the launcher confirms parser removal."""
    image = os.environ.get("PCAP_HUNTER_JOB_IMAGE", "")
    if not image.strip():
        raise CaptureConfigurationError("Set PCAP_HUNTER_JOB_IMAGE to a trusted local PCAP Hunter runtime image.")

    staging = _staging_directory(staging or os.environ.get("PCAP_HUNTER_JOB_STAGING"), "PCAP_HUNTER_JOB_STAGING")
    attempts = _upload_staging(staging)
    input_staging = _staging_directory(attempts.input_root, "PCAP_HUNTER_JOB_INPUT_STAGING")
    docker = _docker()
    image_id, platform = _parser_image(docker, image)
    result_root = _volume_root(docker, "PCAP_HUNTER_JOB_STAGING_VOLUME")
    input_root = _volume_root(docker, "PCAP_HUNTER_JOB_INPUT_STAGING_VOLUME")
    if input_root is None and input_staging == staging:
        input_root = result_root
    attempts.reconcile(docker)
    with attempts.attempt() as (attempt, uploads, result_dir):
        output = result_dir / "results"
        output.mkdir()
        yield ParserAttempt(docker, image_id, platform, attempts, attempt, uploads, output, input_root, result_root)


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

    with parser_attempt(staging) as attempt, ExitStack() as checkpoints:
        output = attempt.output
        uploads = attempt.inputs
        docker = attempt.docker
        capture = uploads / ("capture" + source.suffix.lower())
        identity = _copy_snapshot(source, capture, deadline)
        partial[0].capture_input = identity
        if identity is None or deadline.expired():
            phase.done("Stopped: job deadline reached")
            return partial
        capture.chmod(0o444)
        limits = TransferLimits.for_capture(resolve_packet_limit(options.pyshark_packet_limit), identity.byte_count)
        staging_warning = None
        if options.do_carve and options.do_yara:
            custom = bool(rules_directory.strip())
            try:
                staged, rules_hash = _stage_rules(
                    Path(rules_directory) if custom else paths.yara_rules, output / "rules", required=custom
                )
            except (OSError, ValueError, RuntimeError):
                staged, rules_hash = False, None
            if identity is not None:
                identity = replace(identity, rules_sha256=rules_hash)
                partial[0].capture_input = identity
            if not staged:
                staging_warning = "yara_rules_staging_incomplete"
                partial[0].warnings.append(staging_warning)
        if deadline.expired():
            phase.done("Stopped: job deadline reached")
            return partial
        remaining = deadline.remaining_seconds()
        command = [
            case_id,
            json.dumps({key: getattr(options, key) for key in PARSER_OPTIONS}),
            str(max(0.001, remaining - min(5.0, remaining / 10))),
            "--custom-rules" if rules_directory.strip() else "--default-rules",
        ]
        files = {}
        progress_reader = ParserProgressReader(progress)
        with attempt.container(capture, "app.services.capture_job", command) as container:
            if not deadline.expired():
                docker.request("POST", f"/containers/{container}/start")
            next_heartbeat = time.monotonic()
            while not deadline.expired():
                if heartbeat is not None and time.monotonic() >= next_heartbeat:
                    if not heartbeat():
                        raise RuntimeError("Isolated parser lost its job lease")
                    next_heartbeat = time.monotonic() + 5
                state = docker.json("GET", f"/containers/{container}/json")["State"]
                progress_reader.poll(output)
                if deadline.expired():
                    break
                if not state["Running"]:
                    break
                time.sleep(min(POLL_SECONDS, deadline.remaining_seconds()))
            # Hold inode references before force removal. Read and decode only
            # after the launcher confirms the writer can no longer modify them.
            for name in RESULT_CANDIDATES:
                limit = 32 if name == "packet-count.json" else limits.max_bytes
                try:
                    files[name] = checkpoints.enter_context(open_job_result(output / name, limit))
                except FileNotFoundError:
                    continue
                except (OSError, ValueError):
                    logger.warning("Ignoring an unreadable isolated parser checkpoint")
        progress_reader.poll(output)
        recovered, checkpoint = _collect_parser_result(files, limits)
        expired = deadline.expired()
        if checkpoint == "packet-count.json":
            if recovered is not None:
                partial[0].packet_count = recovered
                partial[0].stages_run.append("pcap_count")
            elif not expired:
                raise ValueError("Isolated capture parser did not produce a usable result")
            if not expired:
                partial[0].warnings.remove(WARNING_JOB_DEADLINE)
                partial[0].warnings.append("parser_result_incomplete")
            phase.done("Stopped: job deadline reached" if expired else "Recovered partial parser results")
            return partial
        fields, ja3, yara = recovered
        result = PipelineResult(case_id=case_id, capture_input=identity, **fields)
        if staging_warning:
            result.warnings.append(staging_warning)
        if expired and WARNING_JOB_DEADLINE not in result.warnings:
            result.warnings.append(WARNING_JOB_DEADLINE)
        elif not expired and checkpoint != "result.json":
            result.warnings.append("parser_result_incomplete")
        if options.do_carve and (retention := _carved_run_retention_seconds()):
            _prune_stale_run_dirs(paths.carved, retention)
        restored = _restore_carves(result.carved_items, output, paths)
        warn_dropped_rows(result.warnings, len(result.carved_items) - len(restored))
        result.carved_items = restored
        if not progress_reader.reported:
            phase.done("Offline parsing complete")
        return result, ja3, restore_yara_paths(yara, result.carved_items)


def _publish_result(
    output: Path,
    result: PipelineResult,
    ja3: Ja3Evidence,
    yara: dict | None,
    *,
    name: str = "result.json",
    limits: TransferLimits = DEFAULT_LIMITS,
) -> None:
    data = {key: value for key, value in result.to_dict().items() if key in RESULT_FIELDS}
    data.update(
        features={
            key: value
            for key, value in result.features.items()
            if key not in {"http_analysis", "notice_analysis", "zeek_file_hashes"}
        },
        carved_items=[{key: value for key, value in item.items() if key != "path"} for item in result.carved_items],
        zeek_tables={
            name: json.loads(table.to_json(orient="records", date_format="iso"))
            for name, table in result.zeek_tables.items()
        },
    )
    perf = (result.capture_metrics or {}).get("perf")
    raw = encode_blob("job_result", {"result": data, "ja3": asdict(ja3), "yara": yara, "perf": perf})
    if len(raw) > limits.max_bytes:
        raise ValueError("Complete parser result exceeds the result limit")
    publish(output, name, raw)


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
    validate_socket_free_host()
    guard_worker_parser_commands()
    # Backstop if the worker controlling the Docker API dies.
    signal.setitimer(signal.ITIMER_REAL, max(0.001, args.budget + 15))
    for name in ("tmp", "home", "work"):
        Path("/job", name).mkdir(exist_ok=True)
    options = PipelineOptions(
        **json.loads(args.options), osint_enabled=False, llm_enabled=False, deadline=JobDeadline.after(args.budget)
    )
    limits = TransferLimits.for_capture(
        resolve_packet_limit(options.pyshark_packet_limit), Path(args.capture).stat().st_size
    )
    output = Path("/job/results")
    progress = CallbackProgress(ParserProgressWriter(output))

    def save_parsed(parsed: PipelineResult, name: str = "parsed.json") -> None:
        try:
            if name == "parsed.json" and not options.pre_count:
                parsed.packet_count = parsed.features.get("parse_stats", {}).get("lines_read", 0)
            ja3 = derive_ja3_evidence(parsed.zeek_log_paths, max_rows=limits.analysis_rows)
            _publish_result(output, parsed, ja3, None, name=name, limits=limits)
        except (ValueError, OSError):
            logger.warning("Could not publish the isolated parser checkpoint")

    result = run_pipeline(
        args.capture,
        args.case_id,
        options,
        progress,
        packet_count_checkpoint=lambda count: publish(output, "packet-count.json", json.dumps(count).encode()),
        parsing_checkpoint=save_parsed,
        parse_stage_checkpoint=lambda stage, parsed: save_parsed(parsed, PARSE_CHECKPOINTS[stage]),
    )
    for item in result.carved_items:
        source = Path(item["path"])
        destination = output / source.name
        if not destination.exists():
            shutil.copyfile(source, destination)
    yara = None
    ja3 = derive_ja3_evidence(result.zeek_log_paths, max_rows=limits.analysis_rows)
    if options.do_yara and result.carved_items and not options.deadline.expired():
        _publish_result(output, result, ja3, None, limits=limits)
        rule_sources = [str(output / "rules")]
        if not args.custom_rules:
            rule_sources.insert(0, "/app/app/data/yara")
        try:
            with result.time_optional_stage("yara_scan") as mark_partial:
                yara = scan_carved_files(
                    result.carved_items,
                    rules_dirs=rule_sources,
                    phase=progress.start_phase("YARA Scanning"),
                    deadline=options.deadline,
                    isolated_rules=True,
                )
                if mark_partial is not None and scan_was_truncated(yara):
                    mark_partial()
            result.warnings.extend(warning for warning in yara["warnings"] if warning not in result.warnings)
            result.stages_run.append("yara_scan")
        except Exception:
            logger.exception("Isolated YARA scan failed")
            result.warnings.append("yara_failed")
    else:
        result.stages_run.append("yara_scan_skipped")
    result.refresh_perf()
    _publish_result(output, result, ja3, yara, limits=limits)


if __name__ == "__main__":
    main()
