"""Lease and reconcile the private staging of upload parser containers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

from app.services.job_container import CleanupError, Docker, remove_job_container

OWNER_LABEL = "io.pcap-hunter.upload.owner"
ATTEMPT_LABEL = "io.pcap-hunter.upload.attempt"
PREFIX = "ph-upload-"
_ATTEMPT = re.compile(r"[0-9a-f]{32}\Z")
# A create whose reply was lost can still be in progress during the first lookup.
_PENDING_CREATE_GRACE_SECONDS = 60


@contextmanager
def _lock(directory: Path, *, nonblocking=False, missing_ok=False):
    import fcntl

    try:
        fd = os.open(directory / "controller.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except FileNotFoundError:
        if not missing_ok:
            raise
        yield True
        return
    try:
        try:
            flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
            fcntl.flock(fd, flags)
        except BlockingIOError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


@dataclass(frozen=True)
class UploadStaging:
    input_root: Path
    result_root: Path

    @property
    def owner(self) -> str:
        deployment = os.environ.get("PCAP_HUNTER_CAPTURE_OWNER")
        if deployment is None:
            deployment = str(self.result_root.resolve())
        return hashlib.sha256(deployment.encode()).hexdigest()

    def paths(self, attempt: str) -> tuple[Path, Path]:
        return self.input_root / (PREFIX + attempt + "-input"), self.result_root / (PREFIX + attempt + "-output")

    def labels(self, attempt: str) -> dict[str, str]:
        return {OWNER_LABEL: self.owner, ATTEMPT_LABEL: attempt}

    @contextmanager
    def attempt(self):
        attempt = uuid4().hex
        inputs, results = self.paths(attempt)
        inputs.mkdir(mode=0o700)
        preserve = False
        try:
            with _lock(inputs):
                results.mkdir(mode=0o700)
                # Older reconcilers only know the output lease during a rolling restart.
                with _lock(results):
                    yield attempt, inputs, results
        except CleanupError:
            preserve = True
            raise
        finally:
            if not preserve:
                self.discard(attempt)

    def discard(self, attempt: str) -> None:
        for directory in self.paths(attempt):
            shutil.rmtree(directory, ignore_errors=True)

    @contextmanager
    def _recovery_lease(self, attempt):
        inputs, results = self.paths(attempt)
        if inputs.is_symlink() or results.is_symlink():
            yield False
            return
        with _lock(inputs, nonblocking=True, missing_ok=True) as acquired:
            if not acquired:
                yield False
                return
            # Controllers started before the input lease was introduced lock the output half.
            with _lock(results, nonblocking=True, missing_ok=True) as acquired_output:
                yield acquired_output

    def reconcile(self, docker: Docker) -> None:
        """Remove orphans for this deployment while respecting live controller locks."""
        query = urlencode({"all": "1", "filters": json.dumps({"label": [OWNER_LABEL + "=" + self.owner]})})
        observed = set()
        for found in docker.json("GET", "/containers/json?" + query):
            labels = found["Labels"]
            attempt = labels.get(ATTEMPT_LABEL, "")
            if (
                labels.get(OWNER_LABEL) != self.owner
                or not _ATTEMPT.fullmatch(attempt)
                or "/" + PREFIX + attempt not in found["Names"]
            ):
                continue
            observed.add(attempt)
            with self._recovery_lease(attempt) as acquired:
                if acquired:
                    remove_job_container(docker, found["Id"])
                    self.discard(attempt)

        # A prior create may not have returned an identity, or a successful
        # removal may have lost its reply. Keep the attempt until the daemon
        # confirms that name is absent, with grace for an in-flight create.
        for root, suffix in ((self.result_root, "-output"), (self.input_root, "-input")):
            for folder in root.glob(PREFIX + "*" + suffix):
                attempt = folder.name[len(PREFIX) : -len(suffix)]
                if not _ATTEMPT.fullmatch(attempt) or attempt in observed or folder.is_symlink() or not folder.is_dir():
                    continue
                observed.add(attempt)
                # Check age before acquiring a legacy attempt's first lock, which updates mtime.
                try:
                    newest = max(path.stat().st_mtime for path in self.paths(attempt) if path.is_dir())
                except (FileNotFoundError, ValueError):
                    continue
                if time.time() - newest < _PENDING_CREATE_GRACE_SECONDS:
                    continue
                with self._recovery_lease(attempt) as acquired:
                    if acquired and docker.json("GET", f"/containers/{PREFIX}{attempt}/json", missing=True) is None:
                        self.discard(attempt)
