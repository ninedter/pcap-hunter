"""Trusted Docker launcher. Capture parsers never receive this service's socket or spool."""

from __future__ import annotations

import json
import logging
import os
import re
import signal
import stat
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlencode

from app.agents.spool import LAUNCHER_FAILED, LAUNCHER_HEARTBEAT, atomic_json, input_root, output_root
from app.services.job_container import (
    MAX_RESULT,
    container_spec,
    job_container,
    read_regular,
)
from app.services.job_container import (
    CleanupError as CleanupError,
)
from app.services.job_container import (
    Docker as Docker,
)
from app.services.job_container import (
    DockerError as DockerError,
)
from app.services.job_container import (
    DockerUnavailable as DockerUnavailable,
)
from app.services.job_container import (
    decode_stdout as decode_stdout,
)

JOB = re.compile(r"j_[a-f0-9]{16}")
OWNER = "org.pcap-hunter.runner"
MANAGED = "org.pcap-hunter.agent-job"
JOB_LABEL = "org.pcap-hunter.job"
# Docker refusing one job (create/start) is retried this many times, then reported.
MAX_JOB_ATTEMPTS = 3
JOB_RETRY_SECONDS = 5.0
JOB_RETRY_LIMIT_SECONDS = 60.0
logger = logging.getLogger(__name__)


class StartedJobFailed(RuntimeError):
    """Docker failed a request for a job whose parser container had already started.

    Such a job is failed once instead of retried: a hostile parser that starves the
    exec/inspect calls must not earn further full runs of the serial launcher.
    """


def job_spec(job_id, image, volume, owner):
    if not JOB.fullmatch(job_id):
        raise ValueError("Invalid job identity")
    return container_spec(
        image,
        entrypoint=["python", "-m", "app.agents.worker"],
        command=["--job", job_id],
        environment=("PCAP_HUNTER_AGENT_INPUT=/job/inbox", "PCAP_HUNTER_AGENT_OUTPUT=/job/results"),
        labels={OWNER: owner, MANAGED: "1", JOB_LABEL: job_id},
        mounts=[
            {
                "Type": "volume",
                "Source": volume,
                "Target": "/job/inbox/" + job_id,
                "ReadOnly": True,
                "VolumeOptions": {"NoCopy": True, "Subpath": job_id},
            }
        ],
    )


class Supervisor:
    def __init__(self, docker, image, volume, owner, *, budget=600, stopping=None, retry_delay=JOB_RETRY_SECONDS):
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", owner):
            raise ValueError("Invalid runner owner")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", volume):
            raise ValueError("Invalid input volume")
        self.docker, self.volume, self.owner = docker, volume, owner
        self.budget, self.stopping = budget, stopping or threading.Event()
        self.retry_delay, self.poll = retry_delay, 1.0
        self.failures = {}  # job id -> (failed attempts, monotonic time of the next attempt)
        inspected = docker.json("GET", "/images/" + quote(image, safe="") + "/json")
        self.image, self.platform = inspected["Id"], "linux/" + inspected["Architecture"]
        if inspected["Os"] != "linux" or inspected["Architecture"] not in {"amd64", "arm64"}:
            raise ValueError("Unsupported job image platform")
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", self.image):
            raise ValueError("Job image must resolve to an immutable image")
        metadata = docker.json("GET", "/volumes/" + quote(volume, safe=""))
        if metadata.get("Labels", {}).get("com.docker.compose.project") != owner:
            raise ValueError("Input volume belongs to a different Compose project")
        info = docker.json("GET", "/info")
        if not any(s.startswith("name=seccomp,") and "unconfined" not in s for s in info["SecurityOptions"]):
            raise ValueError("Docker's default seccomp policy is required")

    def owned(self, container):
        labels = container.get("Labels", {})
        job_id = labels.get(JOB_LABEL, "")
        expected = "/ph-" + self.owner + "-" + job_id
        return (
            labels.get(OWNER) == self.owner
            and labels.get(MANAGED) == "1"
            and JOB.fullmatch(job_id)
            and expected in container.get("Names", [])
        )

    def recover(self, job_id=None):
        """Remove this launcher's job containers; only correctly named and labelled ones.

        Args:
            job_id: Limit removal to one job, e.g. before retrying a create whose
                first attempt may have left a container behind.
        """
        query = urlencode({"all": "1", "filters": json.dumps({"label": [OWNER + "=" + self.owner, MANAGED + "=1"]})})
        for container in self.docker.json("GET", "/containers/json?" + query):
            if self.owned(container) and job_id in (None, container["Labels"][JOB_LABEL]):
                self.docker.request("DELETE", "/containers/" + container["Id"] + "?force=1&v=0")

    def run_job(self, job_id):
        folder = input_root() / job_id
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError("Invalid job directory")
        request = read_regular(folder / "request.json", 4096)
        if not isinstance(request, dict):
            raise ValueError("Invalid job request")
        case_id = request.get("case_id")
        if (
            request.get("job_id") != job_id
            or not isinstance(case_id, str)
            or not re.fullmatch(r"[a-f0-9]{12}", case_id)
        ):
            raise ValueError("Invalid job request")
        if folder.is_symlink() or (folder / "capture.pcap").is_symlink():
            raise ValueError("Invalid job input")
        capture = (folder / "capture.pcap").stat()
        if not stat.S_ISREG(capture.st_mode) or not 24 <= capture.st_size <= 100 * 1024**2:
            raise ValueError("Invalid job capture")
        if (folder / "cancel.json").exists():
            return {"ok": False, "error_code": "cancelled"}
        name = "ph-" + self.owner + "-" + job_id
        spec = job_spec(job_id, self.image, self.volume, self.owner)
        with job_container(self.docker, spec, name=name, platform=self.platform) as container:
            started = False
            try:
                self.docker.request("POST", f"/containers/{container}/start")
                started = True
                deadline = time.monotonic() + self.budget
                while not self.stopping.is_set():
                    # The broker retires the whole input directory once it has closed a job.
                    if (folder / "cancel.json").exists() or not folder.exists():
                        return {"ok": False, "error_code": "cancelled"}
                    if time.monotonic() >= deadline:
                        return {"ok": False, "error_code": "agent_time_budget_exceeded"}
                    inspected = self.docker.json("GET", f"/containers/{container}/json")
                    if not inspected["State"]["Running"]:
                        return {"ok": False, "error_code": "offline_worker_failed"}
                    Path("/tmp/agent-worker-heartbeat").touch()
                    atomic_json(output_root() / (job_id + ".heartbeat"), {"heartbeat": time.time()})
                    try:
                        result = self.docker.read_file(container, "/job/results/" + job_id + ".json", MAX_RESULT)
                    except DockerError as error:
                        raise ValueError("Unreadable parser output") from error
                    if result is not None:
                        receipt = {
                            "job_id": job_id,
                            "backend": "docker-per-job",
                            "image_id": self.image,
                            "container_id": container,
                            "network": "none",
                            "input_scope": "single-read-only-job",
                            "scratch": "private-tmpfs",
                        }
                        return result, receipt
                    self.stopping.wait(1)
                return None  # A restart replays this job; never acknowledge a live parser.
            except (DockerError, DockerUnavailable, KeyError, TypeError) as error:
                if not started:
                    raise  # Nothing ran yet: serve() retries create/start with a backoff.
                raise StartedJobFailed("Docker failed a running job") from error

    def job_failed(self, job_id, attempts):
        """Record one Docker failure for a job; give up after a bounded number.

        Returns:
            A trusted failure payload once the attempts are exhausted, otherwise
            None so the job is retried after a backoff while other jobs proceed.
        """
        if attempts >= MAX_JOB_ATTEMPTS:
            self.failures.pop(job_id, None)
            logger.exception("Docker failed isolated job %s %d times; reporting a launcher failure", job_id, attempts)
            return {"ok": False, "error_code": LAUNCHER_FAILED}
        delay = min(self.retry_delay * 2 ** (attempts - 1), JOB_RETRY_LIMIT_SECONDS)
        self.failures[job_id] = (attempts, time.monotonic() + delay)
        logger.exception(
            "Docker failed isolated job %s (attempt %d of %d); retrying in %.0f s",
            job_id,
            attempts,
            MAX_JOB_ATTEMPTS,
            delay,
        )
        return None

    def serve(self):
        output_root().mkdir(parents=True, exist_ok=True)
        self.recover()
        while not self.stopping.is_set():
            self.docker.request("GET", "/_ping")
            Path("/tmp/agent-worker-heartbeat").touch()
            # Trusted liveness for the broker's deadline: Docker answered this pass.
            atomic_json(output_root() / LAUNCHER_HEARTBEAT, {"heartbeat": time.time()})
            present = set()
            for folder in sorted(input_root().glob("j_*")):
                if self.stopping.is_set():
                    break
                job_id = folder.name
                if not JOB.fullmatch(job_id) or folder.is_symlink():
                    continue
                present.add(job_id)
                output = output_root() / (job_id + ".json")
                if output.exists() or not (folder / "request.json").exists():
                    continue
                attempts, retry_at = self.failures.get(job_id, (0, 0.0))
                if time.monotonic() < retry_at:
                    continue  # Backing off; later jobs are not held up.
                try:
                    if attempts:
                        self.recover(job_id)  # A failed create may still have left a container.
                    payload = self.run_job(job_id)
                    self.failures.pop(job_id, None)
                except (ValueError, OSError, RecursionError):
                    payload = {"ok": False, "error_code": "offline_worker_failed"}
                    self.failures.pop(job_id, None)
                    logger.exception("Invalid isolated job %s", job_id)
                except StartedJobFailed:
                    # The parser had started and its container is confirmed removed (else
                    # CleanupError). It already consumed a run, so it is failed once.
                    payload = {"ok": False, "error_code": LAUNCHER_FAILED}
                    self.failures.pop(job_id, None)
                    logger.exception("Docker failed isolated job %s after its parser started; not retrying", job_id)
                except (DockerError, DockerUnavailable, KeyError, TypeError):
                    # Docker refused, dropped or mangled a create/start request for this job.
                    # The container, if any, is already confirmed removed (else CleanupError).
                    payload = self.job_failed(job_id, attempts + 1)
                if isinstance(payload, tuple):
                    data, receipt = payload
                    atomic_json(output_root() / (job_id + ".isolation"), receipt)
                    temporary = output.with_suffix(".collecting")
                    try:
                        temporary.write_bytes(data)
                        os.replace(temporary, output)
                    finally:
                        temporary.unlink(missing_ok=True)
                elif payload is not None:
                    atomic_json(output, payload)
            for cached in output_root().iterdir():
                job_id = cached.name.split(".", 1)[0]
                if (
                    JOB.fullmatch(job_id)
                    and not (input_root() / job_id).exists()
                    and time.time() - cached.lstat().st_mtime > 60
                ):
                    cached.unlink(missing_ok=True)
            if not self.stopping.is_set():
                self.failures = {job_id: state for job_id, state in self.failures.items() if job_id in present}
            self.stopping.wait(self.poll)


def run(create, stopping, *, first_delay=1.0, limit=60.0):
    """Keep one launcher serving, backing off while Docker is unavailable.

    Exiting on a Docker outage would make the orchestrator restart the launcher
    in a tight loop. Daemon-level failures are retried here with exponential
    backoff instead; every retry re-enters ``serve()``, which first removes any
    job container left behind, so a parser is never acknowledged while alive.
    Configuration errors and programming errors still propagate and stop the
    launcher (fail closed).

    Args:
        create: Zero-argument factory for the ``Supervisor`` (it validates the
            image, volume and seccomp policy against the daemon).
        stopping: Event set on shutdown.
        first_delay: Initial backoff in seconds.
        limit: Maximum backoff in seconds.
    """
    supervisor, delay = None, first_delay
    while not stopping.is_set():
        began = time.monotonic()
        try:
            if supervisor is None:
                supervisor = create()
            supervisor.serve()
            continue
        except (DockerUnavailable, CleanupError) as error:
            failure = error
        except DockerError as error:
            if supervisor is None:
                raise  # The daemon rejected the configured image or volume.
            failure = error
        if time.monotonic() - began > limit:
            delay = first_delay  # It served healthily for a while; start the backoff afresh.
        logger.error("Docker is unavailable or refused the launcher; retrying in %.1f s", delay, exc_info=failure)
        stopping.wait(delay)
        delay = min(delay * 2, limit)


def main():
    logging.basicConfig(level=logging.INFO)
    stopping = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stopping.set())
    docker = Docker(os.getenv("PCAP_HUNTER_DOCKER_SOCKET", "/var/run/docker.sock"))
    image, volume = os.environ["PCAP_HUNTER_JOB_IMAGE"], os.environ["PCAP_HUNTER_AGENT_INPUT_VOLUME"]
    owner = os.environ["PCAP_HUNTER_RUNNER_OWNER"]
    run(lambda: Supervisor(docker, image, volume, owner, stopping=stopping), stopping)


if __name__ == "__main__":
    main()
