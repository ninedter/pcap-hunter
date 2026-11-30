"""The isolated agent worker records its enforced offline policy with each result."""

from __future__ import annotations

import json

import pytest

from app.agents import provenance, worker
from app.pipeline import runner
from app.pipeline.runner import PipelineResult


@pytest.mark.parametrize("yara_warnings", [[], ["yara_budget_exceeded"]])
def test_agent_worker_records_offline_egress_in_analysis_metrics(tmp_path, monkeypatch, yara_warnings):
    job_id = "j_0123456789abcdef"
    inbox = tmp_path / "inbox" / job_id
    inbox.mkdir(parents=True)
    (inbox / "capture.pcap").write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    (inbox / "request.json").write_text(json.dumps({"job_id": job_id, "case_id": "0123456789ab"}))
    results = tmp_path / "results"
    results.mkdir()
    monkeypatch.setattr(worker, "input_root", lambda: inbox.parent)
    monkeypatch.setattr(worker, "output_root", lambda: results)
    monkeypatch.setattr(
        runner,
        "run_pipeline",
        lambda *args, **kwargs: PipelineResult(
            case_id="0123456789ab",
            features={"flows": []},
            capture_metrics={},
            carved_items=[{"path": "fixture.carved.gz", "sha256": "ab" * 32}],
        ),
    )
    monkeypatch.setattr(provenance, "capture_provenance", lambda *args, **kwargs: {})

    monkeypatch.setattr("app.pipeline.yara_scan.scan_carved_files", lambda items: {"warnings": yara_warnings})
    worker.process(job_id)

    payload = json.loads((results / f"{job_id}.json").read_text())
    assert payload["result"]["capture_metrics"]["egress"] == {
        "policy": "offline",
        "rdns": {"lookups": 0, "skipped": 0, "cache_hits": 0, "timeouts": 0},
        "osint_requests": {},
        "llm": {"provider": None, "endpoint_class": None, "attempted": False, "blocked": False},
    }
    stage = payload["result"]["capture_metrics"]["perf"]["stages"]["yara_scan"]
    assert stage["partial"] is bool(yara_warnings)
