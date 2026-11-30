# prep-release re-review

Reviewed clean `wt/prep-release` at `fa9f176` against `.agent-review.md` and the fix diff. Read-only; no Docker or registry publication.

1. **FIXED (Major, early tags):** `.github/workflows/release.yml:284-314` creates a uniquely named staging index, checks its digest and exact amd64/arm64 children, then attests that digest. The dependent `promote` job creates the version tag only afterward (`:316-355`); moving aliases follow. Failure of index inspection or attestation leaves release tags untouched. `tests/test_release_workflow.py:92-109` guards the dependency and order. Docker documents that copying a single source index with `imagetools create` preserves its digest: https://docs.docker.com/reference/cli/docker/buildx/imagetools/create.

2. **FIXED (Major, alias race):** All `promote` jobs share job-level concurrency group `pcap-hunter-ghcr-promotion` with `queue: max` (`release.yml:323-328`). Inside that lock, the job reads published GHCR version tags, then computes aliases numerically (`:356-405`; `scripts/release_tagging.py:24-57`). Independent probe with published `v3.2.0,v3.3.0` returned only `3.2` for late `v3.2.0` and `3.3,latest` for `v3.3.0`. `tests/test_release_tagging.py` covers both minor and patch out-of-order completion. GitHub documents job-level `queue: max` with up to 100 pending jobs: https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency.

3. **FIXED (Minor, CI test coverage):** `.github/workflows/ci.yml:55-62` invokes both focused Python test files in `quick`; `:123-130` mounts the workflow and tagging script into each canonical test image. `tests/test_release_workflow.py:17-21` now raises on a missing file. The missing-workflow probe failed all five tests (expected), rather than skipping. Both direct-script invocations used by `quick` exited 0.

**New issues:** None found in the changed paths. GHCR token access, live index/attestation behavior, and native build remain unverified until the first release run.

**Validation:** `PYTHONPATH=. /Users/ninedter/Documents/Git\ Related/GitHub/ninedter/pcap-hunter/.venv/bin/python -m pytest tests/test_release_workflow.py tests/test_release_tagging.py -q -p no:cacheprovider` → **10 passed in 0.13s**. `git diff --check claude/review-roadmap..wt/prep-release` passed; worktree remains clean.

**Verdict: MERGE.**
