"""Offline controls for the Docker Engine launch specification."""

import hashlib
from pathlib import Path
from shutil import copyfile
from types import SimpleNamespace

import pytest

from app.services.job_container import bind_job_mounts, container_spec, read_job_result

IMAGE = "sha256:" + "a" * 64
CAPTURE = Path(__file__).parent / "fixtures" / "tiny.pcap"


@pytest.mark.parametrize("platform", ["darwin", "win32"])
@pytest.mark.parametrize("jobs_mode", [None, "external", "in-process"])
def test_capture_execution_requires_explicit_opt_in_for_host_parsing(monkeypatch, platform, jobs_mode):
    from app.security import capture_guard
    from app.services.capture_job import capture_execution

    monkeypatch.setattr(capture_guard, "docker_socket_present", lambda: True)
    monkeypatch.setattr(capture_guard, "sys", SimpleNamespace(platform=platform))
    if jobs_mode is None:
        monkeypatch.delenv("PCAP_HUNTER_JOBS_MODE", raising=False)
    else:
        monkeypatch.setenv("PCAP_HUNTER_JOBS_MODE", jobs_mode)
    monkeypatch.delenv("PCAP_HUNTER_CAPTURE_EXECUTION", raising=False)
    assert capture_execution() == "container"
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    assert capture_execution() == "in-process"


def test_linux_remembers_socket_declaration_after_environment_changes(monkeypatch):
    from app.security import capture_guard
    from app.services.capture_job import capture_execution

    monkeypatch.setattr(capture_guard, "_configured_sockets", set())
    monkeypatch.setattr(capture_guard, "_socket_marker_seen", False)
    monkeypatch.setattr(capture_guard, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(capture_guard.os.path, "lexists", lambda path: False)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("PCAP_HUNTER_CAPTURE_EXECUTION", raising=False)
    monkeypatch.setenv("PCAP_HUNTER_JOB_SOCKET_MOUNTED", "1")
    assert capture_execution() == "container"

    monkeypatch.delenv("PCAP_HUNTER_JOB_SOCKET_MOUNTED")
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    with pytest.raises(ValueError, match="Docker socket"):
        capture_execution()


def test_linux_without_container_markers_rejects_a_late_socket(monkeypatch, tmp_path):
    from app.security import capture_guard
    from app.security.parser_exec import parser_command
    from app.services.capture_job import capture_execution

    lexists = capture_guard.os.path.lexists
    # A private cgroup namespace can report only its root, with no marker files.
    cgroup = tmp_path / "self-cgroup"
    cgroup.write_text("0::/\n")
    monkeypatch.setattr(capture_guard, "_CONTAINER_MARKER_PATHS", (tmp_path / ".containerenv",), raising=False)
    monkeypatch.setattr(capture_guard, "_PROC_CGROUP_PATH", cgroup, raising=False)
    monkeypatch.setattr(capture_guard, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(capture_guard, "_configured_sockets", set())
    monkeypatch.setattr(capture_guard, "_socket_marker_seen", False)
    monkeypatch.delenv("PCAP_HUNTER_JOB_SOCKET_MOUNTED", raising=False)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(capture_guard.os.path, "lexists", lambda path: Path(path) == socket and lexists(path))
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    socket = tmp_path / "later.sock"
    monkeypatch.setenv("PCAP_HUNTER_DOCKER_SOCKET", str(socket))
    assert capture_execution() == "in-process"
    with capture_guard.guarded_parser_commands(allow_host_socket=True):
        monkeypatch.delenv("PCAP_HUNTER_DOCKER_SOCKET")
        socket.touch()
        with pytest.raises(ValueError, match="Docker socket"):
            capture_execution()
        with pytest.raises(ValueError, match="Docker socket"):
            parser_command(["tshark", "-r", str(CAPTURE)])
        parser_command(["tshark", "--version"])


def test_host_opt_in_is_limited_to_the_active_parse(monkeypatch):
    from app.security import capture_guard
    from app.security.parser_exec import parser_command

    monkeypatch.setattr(capture_guard, "docker_socket_present", lambda: True)
    monkeypatch.setattr(capture_guard, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(capture_guard, "_guard_parser_commands", True)
    command = ["tshark", "-r", str(CAPTURE)]
    with capture_guard.guarded_parser_commands(allow_host_socket=True):
        parser_command(command)
    with pytest.raises(ValueError, match="Docker socket"):
        parser_command(command)


def test_bind_job_container_isolation(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    capture = uploads / "capture.pcap"
    copyfile(CAPTURE, capture)
    results = tmp_path / "results"
    results.mkdir()
    monkeypatch.setenv("PCAP_HUNTER_API_KEY", "test-secret")

    command = container_spec(
        IMAGE,
        entrypoint=["python", "-m", "app.agents.worker"],
        mounts=bind_job_mounts(capture, uploads, results),
    )

    assert command["Image"] == IMAGE
    assert command["User"] == "1000:1000"
    assert command["WorkingDir"] == "/app"
    assert command["Entrypoint"] == ["python", "-m", "app.agents.worker"]
    assert command["Healthcheck"] == {"Test": ["NONE"]}
    assert set(command["Env"]) == {
        "HOME=/job/home",
        "TMPDIR=/job/tmp",
        "PCAP_HUNTER_DATA_DIR=/job/work",
    }
    host = command["HostConfig"]
    assert host["NetworkMode"] == "none"
    assert host["ReadonlyRootfs"] is True
    assert host["Privileged"] is False
    assert host["CapDrop"] == ["ALL"]
    assert host["SecurityOpt"] == ["no-new-privileges:true"]
    assert host["PidMode"] == ""
    assert host["IpcMode"] == "private"
    assert host["CgroupnsMode"] == "private"
    assert host["Init"] is True
    assert host["Memory"] == host["MemorySwap"] == 3 * 1024**3
    assert host["NanoCpus"] == 2_000_000_000
    assert host["PidsLimit"] == 256
    assert host["Ulimits"] == [{"Name": "nofile", "Soft": 1024, "Hard": 1024}]
    assert host["LogConfig"] == {"Type": "none", "Config": {}}
    assert host["Tmpfs"] == {
        "/job": "rw,nosuid,nodev,size=2g,uid=1000,gid=1000,mode=0700",
        "/tmp": "rw,nosuid,nodev,size=128m,mode=1777",
    }
    assert host["Mounts"] == [
        {"Type": "bind", "Source": str(capture.resolve()), "Target": "/job/capture.pcap", "ReadOnly": True},
        {"Type": "bind", "Source": str(results.resolve()), "Target": "/job/results", "ReadOnly": False},
    ]


@pytest.mark.parametrize("symlink", [False, True])
def test_capture_outside_upload_root_is_rejected(tmp_path, symlink):
    outside = tmp_path / "capture.pcap"
    copyfile(CAPTURE, outside)
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    results = tmp_path / "results"
    results.mkdir()
    capture = outside
    if symlink:
        capture = uploads / "capture.pcap"
        capture.symlink_to(outside)
    with pytest.raises(ValueError, match="Invalid job capture"):
        bind_job_mounts(capture, uploads, results)


def test_collect_result_is_bounded_and_rejects_symlinks(tmp_path):
    result = tmp_path / "result.json"
    payload = b'{"ok":true}'
    result.write_bytes(payload)
    assert read_job_result(result, len(payload)) == payload
    with pytest.raises(ValueError, match="Invalid job result"):
        read_job_result(result, len(payload) - 1)
    link = tmp_path / "link.json"
    link.symlink_to(result)
    with pytest.raises(ValueError, match="Invalid job result"):
        read_job_result(link, len(payload))
    assert read_job_result(tmp_path / "missing.json", len(payload)) is None


@pytest.mark.parametrize("expires_during_inspect", [False, True])
@pytest.mark.parametrize("checkpoint_kind", ["count", "joined", "packet", "zeek", "split"])
def test_container_deadline_removes_parser_before_returning_partial(
    tmp_path, monkeypatch, expires_during_inspect, checkpoint_kind
):
    import pandas as pd

    from app.contracts.analysis import Ja3Evidence
    from app.pipeline.progress import CallbackProgress, JobDeadline
    from app.pipeline.runner import PipelineOptions, PipelineResult
    from app.services.capture_job import _publish_result, run_capture_job

    state = []
    checkpoint = None
    capture = tmp_path / "uploads" / "capture.pcap"
    capture.parent.mkdir()
    copyfile(CAPTURE, capture)
    packet_features = {
        "flows": [
            {
                "src": "192.0.2.1",
                "dst": "192.0.2.2",
                "sport": "12345",
                "dport": "443",
                "proto": "tls",
                "count": 12,
                "bytes": 1000,
            }
        ]
    }
    zeek_tables = {"conn.log": pd.DataFrame([{"uid": "Ccheckpoint"}])}
    expected_stages = {
        "count": ["pcap_count"],
        "joined": ["pyshark_pass", "zeek"],
        "packet": ["pyshark_pass"],
        "zeek": ["zeek"],
        "split": ["pyshark_pass", "zeek"],
    }[checkpoint_kind]

    class Engine:
        def json(self, method, path, payload=None):
            nonlocal checkpoint
            if path.startswith("/images/"):
                return {"Id": IMAGE, "Architecture": "arm64", "Os": "linux"}
            if path == "/info":
                return {"SecurityOptions": ["name=seccomp,profile=builtin"]}
            if path.startswith("/containers/json?"):
                return []
            if path.endswith("/json"):
                assert expires_during_inspect
                monkeypatch.setattr(JobDeadline, "expired", lambda self: True)
                return {"State": {"Running": False, "ExitCode": 137}}
            assert path.startswith("/containers/create?")
            state.append("create")
            checkpoint = Path(payload["HostConfig"]["Mounts"][1]["Source"]) / "packet-count.json"
            return {"Id": "b" * 64}

        def request(self, method, path, **kwargs):
            if method == "POST":
                state.append("start")
                capture.write_bytes(b"replacement")
                if checkpoint_kind == "count":
                    checkpoint.write_bytes(b"12")
                else:
                    # These files fit the byte cap, but their envelopes fail
                    # validation. Recovery must continue after removal.
                    (checkpoint.parent / "result.json").write_bytes(b'{"schema_version":999}')
                    names = (
                        {"parsed.json": expected_stages}
                        if checkpoint_kind == "joined"
                        else {
                            "pyshark-pass.json" if stage == "pyshark_pass" else "zeek-parse.json": [stage]
                            for stage in expected_stages
                        }
                    )
                    if checkpoint_kind != "joined":
                        (checkpoint.parent / "parsed.json").write_bytes(b'{"kind":"invalid"}')
                    for name, stages in names.items():
                        have_packets = "pyshark_pass" in stages
                        _publish_result(
                            checkpoint.parent,
                            PipelineResult(
                                case_id="0123456789ab",
                                packet_count=12 if have_packets else 0,
                                stages_run=stages,
                                features=packet_features if have_packets else {},
                                zeek_tables=zeek_tables if "zeek" in stages else {},
                            ),
                            Ja3Evidence([], {}, "not_run"),
                            None,
                            name=name,
                        )
                if not expires_during_inspect:
                    monkeypatch.setattr(JobDeadline, "expired", lambda self: True)
            else:
                assert method == "DELETE" and path.endswith("?force=1&v=0")
                state.append("remove")
                for file in checkpoint.parent.iterdir():
                    file.unlink()

    monkeypatch.setenv("PCAP_HUNTER_JOB_IMAGE", IMAGE)
    monkeypatch.setattr("app.services.capture_job.Docker", Engine)
    result, ja3, yara = run_capture_job(
        str(capture),
        "0123456789ab",
        PipelineOptions(deadline=JobDeadline.after(60), pre_count=checkpoint_kind == "count"),
        CallbackProgress(lambda event: None),
        roots=(capture.parent,),
        staging=tmp_path,
    )
    assert state == ["create", "start", "remove"]
    assert result.case_id == "0123456789ab"
    assert result.packet_count == (0 if checkpoint_kind == "zeek" else 12)
    assert result.capture_input.sha256 == hashlib.sha256(CAPTURE.read_bytes()).hexdigest()
    assert result.capture_input.byte_count == CAPTURE.stat().st_size
    assert result.stages_run == expected_stages
    assert result.warnings == ["job_deadline"]
    assert ja3.coverage == ("unavailable" if checkpoint_kind == "count" else "not_run")
    if "pyshark_pass" in expected_stages:
        assert result.features["flows"][0]["count"] == 12
    if "zeek" in expected_stages:
        assert result.zeek_tables["conn.log"] == [{"uid": "Ccheckpoint"}]
    assert yara is None


def test_upload_adapter_rejects_outside_capture_before_docker(tmp_path, monkeypatch):
    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions
    from app.services.capture_job import run_capture_job

    uploads = tmp_path / "uploads"
    uploads.mkdir()
    capture = tmp_path / "private.pcap"
    copyfile(CAPTURE, capture)

    def unexpected_docker():
        pytest.fail("Docker must not be contacted for an out-of-scope capture")

    monkeypatch.setattr("app.services.capture_job.Docker", unexpected_docker)
    with pytest.raises(ValueError, match="Invalid job capture"):
        run_capture_job(
            str(capture), "0123456789ab", PipelineOptions(), CallbackProgress(lambda event: None), roots=(uploads,)
        )


def test_snapshot_open_rejects_replaced_parent(tmp_path):
    from app.services.capture_job import _capture_source, _open_capture

    uploads = tmp_path / "uploads"
    uploads.mkdir()
    parent = uploads / "subdir"
    parent.mkdir()
    capture = parent / "capture.pcap"
    copyfile(CAPTURE, capture)
    approved = _capture_source(str(capture), (uploads,))
    other = tmp_path / "outside"
    parent.rename(other)
    parent.symlink_to(other, target_is_directory=True)
    with pytest.raises(OSError), _open_capture(approved):
        pytest.fail("A changed directory component must not be followed")


def test_lost_create_reply_reconciles_only_matching_attempt():
    from app.services.job_container import DockerUnavailable, job_container

    class Engine:
        def json(self, method, path, payload=None, **kwargs):
            if method == "POST":
                raise DockerUnavailable("create reply lost")
            assert path == "/containers/ph-upload-test/json"
            return {"Id": "a" * 64, "Config": {"Labels": {"attempt": "test"}}}

        def request(self, method, path, **kwargs):
            assert method == "DELETE"
            removed.append(path)

    removed = []
    with (
        pytest.raises(DockerUnavailable),
        job_container(
            Engine(), {"Labels": {"attempt": "test"}}, name="ph-upload-test", platform="linux/arm64", reconcile=True
        ),
    ):
        pytest.fail("An uncertain create is never started")
    assert removed == ["/containers/" + "a" * 64 + "?force=1&v=0"]


def test_lost_delete_reply_keeps_staging_until_labeled_recovery(tmp_path):
    from app.services.job_container import CleanupError, DockerUnavailable, job_container
    from app.services.upload_attempts import PREFIX, UploadStaging

    staging = UploadStaging(tmp_path, tmp_path)
    container = "b" * 64
    daemon_offline = True
    removed = []

    class Engine:
        def json(self, method, path, payload=None, **kwargs):
            if method == "POST":
                return {"Id": container}
            if daemon_offline:
                raise DockerUnavailable("daemon offline")
            assert path.startswith("/containers/json?")
            return [{"Id": container, "Names": ["/" + PREFIX + attempt], "Labels": staging.labels(attempt)}]

        def request(self, method, path, **kwargs):
            assert method == "DELETE"
            if daemon_offline:
                raise DockerUnavailable("delete reply lost")
            removed.append(path)

    engine = Engine()
    with (
        pytest.raises(CleanupError),
        staging.attempt() as (attempt, inputs, results),
        job_container(
            engine, {"Labels": staging.labels(attempt)}, name=PREFIX + attempt, platform="linux/arm64", reconcile=True
        ),
    ):
        assert inputs.is_dir() and results.is_dir()
    assert inputs.is_dir() and results.is_dir()

    daemon_offline = False
    staging.reconcile(engine)
    assert removed == ["/containers/" + container + "?force=1&v=0"]
    assert not inputs.exists() and not results.exists()


def test_reconciliation_keeps_active_attempt(tmp_path):
    from app.services.upload_attempts import PREFIX, UploadStaging

    staging = UploadStaging(tmp_path, tmp_path)

    class Engine:
        def json(self, method, path):
            return [{"Id": "a" * 64, "Names": ["/" + PREFIX + attempt], "Labels": staging.labels(attempt)}]

        def request(self, *args, **kwargs):
            pytest.fail("A live controller lease must prevent removal")

    with staging.attempt() as (attempt, inputs, results):
        staging.reconcile(Engine())
        assert inputs.is_dir() and results.is_dir()


def test_upload_attempt_keeps_previous_output_lease_for_rolling_restart(tmp_path):
    import fcntl

    from app.services.upload_attempts import UploadStaging

    with (
        UploadStaging(tmp_path, tmp_path).attempt() as (_, _, output),
        (output / "controller.lock").open("a+b") as previous_controller,
        pytest.raises(BlockingIOError),
    ):
        fcntl.flock(previous_controller, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_reconcile_respects_previous_controllers_output_lease(tmp_path):
    import fcntl
    import os
    import time
    from uuid import uuid4

    from app.services.upload_attempts import UploadStaging

    staging = UploadStaging(tmp_path, tmp_path)
    attempt = uuid4().hex
    inputs, output = staging.paths(attempt)
    inputs.mkdir()
    output.mkdir()
    old = time.time() - 3600

    class Engine:
        def json(self, method, path, **kwargs):
            return [] if path.startswith("/containers/json?") else None

    with (output / "controller.lock").open("a+b") as previous_controller:
        fcntl.flock(previous_controller, fcntl.LOCK_EX)
        for path in (inputs, output):
            os.utime(path, (old, old))
        staging.reconcile(Engine())
        assert inputs.is_dir() and output.is_dir()
    os.utime(inputs, (old, old))  # The new reconciler created the missing input lease.
    staging.reconcile(Engine())
    assert not inputs.exists() and not output.exists()


def test_reconcile_input_only_respects_lease_grace_and_container(tmp_path):
    import os
    import time
    from uuid import uuid4

    from app.services.upload_attempts import PREFIX, UploadStaging

    staging = UploadStaging(tmp_path / "disk", tmp_path / "tmpfs")
    staging.input_root.mkdir()
    staging.result_root.mkdir()
    old = time.time() - 3600
    orphans = [uuid4().hex for _ in range(3)]
    aged, young, owned = orphans
    for attempt in orphans:
        inputs, _ = staging.paths(attempt)
        inputs.mkdir()
        copyfile(CAPTURE, inputs / "capture.pcap")
        if attempt != young:
            os.utime(inputs, (old, old))

    class Engine:
        def json(self, method, path, **kwargs):
            if path.startswith("/containers/json?"):
                return []
            assert kwargs == {"missing": True}
            return {"Id": "a" * 64} if path == f"/containers/{PREFIX}{owned}/json" else None

    with staging.attempt() as (_, active, output):
        # Simulate loss of the tmpfs half while its controller still holds the lease.
        from shutil import rmtree

        rmtree(output)
        os.utime(active, (old, old))
        staging.reconcile(Engine())
        assert active.exists()
        assert not staging.paths(aged)[0].exists()
        assert all((staging.paths(a)[0] / "capture.pcap").is_file() for a in (young, owned))
