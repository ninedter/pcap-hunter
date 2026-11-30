"""Offline controls for the Docker Engine launch specification."""

from pathlib import Path
from shutil import copyfile

import pytest

from app.services.job_container import bind_job_mounts, container_spec, read_job_result

IMAGE = "sha256:" + "a" * 64
CAPTURE = Path(__file__).parent / "fixtures" / "tiny.pcap"


@pytest.mark.parametrize("jobs_mode", [None, "external", "in-process"])
def test_capture_execution_requires_explicit_opt_in_for_host_parsing(monkeypatch, jobs_mode):
    from app.services.capture_job import capture_execution

    if jobs_mode is None:
        monkeypatch.delenv("PCAP_HUNTER_JOBS_MODE", raising=False)
    else:
        monkeypatch.setenv("PCAP_HUNTER_JOBS_MODE", jobs_mode)
    monkeypatch.delenv("PCAP_HUNTER_CAPTURE_EXECUTION", raising=False)
    assert capture_execution() == "container"
    monkeypatch.setenv("PCAP_HUNTER_CAPTURE_EXECUTION", "in-process")
    assert capture_execution() == "in-process"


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
def test_container_deadline_removes_parser_before_returning_partial(tmp_path, monkeypatch, expires_during_inspect):
    from app.pipeline.progress import CallbackProgress, JobDeadline
    from app.pipeline.runner import PipelineOptions
    from app.services.capture_job import run_capture_job

    state = []
    checkpoint = None
    capture = tmp_path / "uploads" / "capture.pcap"
    capture.parent.mkdir()
    copyfile(CAPTURE, capture)

    class Engine:
        def json(self, method, path, payload=None):
            nonlocal checkpoint
            if path.startswith("/images/"):
                return {"Id": IMAGE, "Architecture": "arm64", "Os": "linux"}
            if path == "/info":
                return {"SecurityOptions": ["name=seccomp,profile=builtin"]}
            if path.endswith("/json"):
                assert expires_during_inspect
                monkeypatch.setattr(JobDeadline, "expired", lambda self: True)
                return {"State": {"Running": False, "ExitCode": 137}}
            assert path.startswith("/containers/create?")
            state.append("create")
            checkpoint = Path(payload["HostConfig"]["Mounts"][1]["Source"]) / "packet-count.json"
            return {"Id": "b" * 64}

        def request(self, method, path):
            if method == "POST":
                state.append("start")
                checkpoint.write_bytes(b"12")
                if not expires_during_inspect:
                    monkeypatch.setattr(JobDeadline, "expired", lambda self: True)
            else:
                assert method == "DELETE" and path.endswith("?force=1&v=0")
                state.append("remove")

    monkeypatch.setenv("PCAP_HUNTER_JOB_IMAGE", IMAGE)
    monkeypatch.setattr("app.services.capture_job.Docker", Engine)
    result, ja3, yara = run_capture_job(
        str(capture),
        "0123456789ab",
        PipelineOptions(deadline=JobDeadline.after(60)),
        CallbackProgress(lambda event: None),
        roots=(capture.parent,),
        staging=tmp_path,
    )
    assert state == ["create", "start", "remove"]
    assert result.case_id == "0123456789ab"
    assert result.packet_count == 12
    assert result.stages_run == ["pcap_count"]
    assert result.warnings == ["job_deadline"]
    assert ja3.coverage == "unavailable"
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
