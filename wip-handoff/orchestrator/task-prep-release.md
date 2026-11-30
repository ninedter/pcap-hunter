### Phase 3 prep — publish a multi-arch image to GHCR on release tags (STRAT-1)

Every user currently pays the Zeek/TShark source build (~50 min cold). Add a release workflow.
- Read `.github/workflows/ci.yml` (native amd64 `ubuntu-latest` + arm64 `ubuntu-24.04-arm` matrix, GHA layer cache
  per arch, Trivy gate, CycloneDX SBOM, acceptance scripts) and the `Dockerfile` targets.
- Create `.github/workflows/release.yml`: trigger on `push` tags `v*` (+ `workflow_dispatch` with a tag input for
  re-runs). Per-arch native build of the `runtime` target (reuse the same cache scopes as ci.yml so it's warm), run the
  same acceptance controls as ci.yml's platform-test on the candidate (or `needs:` a reusable job — if you convert
  shared steps into a reusable workflow or composite action, put it in NEW files and leave ci.yml untouched; list the
  ci.yml follow-up in your report), push by digest to `ghcr.io/${{ github.repository_owner }}/pcap-hunter`, then a
  merge job creating the multi-arch manifest with tags `<version>`, `<major>.<minor>`, `latest` (only for non-prerelease
  tags), SBOM (CycloneDX) + SLSA build provenance attestation (`actions/attest-build-provenance` or buildx
  `provenance`/`sbom` attestations — choose and justify), and Trivy gate before push.
- Security rules of this repo: every action pinned by full commit SHA (resolve tags to SHAs with
  `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`), top-level `permissions: contents: read`, grant
  `packages: write`, `id-token: write`, `attestations: write` only on the jobs that need them, checkouts with
  `persist-credentials: false`, no untrusted input interpolated into `run:` scripts.
- Lint the YAML: `actionlint` if available (`brew list actionlint` / `go run`… — if not installed, run a YAML parse
  + your own checklist), and add `tests/test_release_workflow.py` that asserts the security rules above (SHA pins,
  permissions scoping, persist-credentials false) by parsing the YAML with PyYAML.
- Docs: create `docs/install-prebuilt-image.md` (EN) and `docs/zh-TW/install-prebuilt-image.md` (Taiwan wording):
  pulling `ghcr.io/ninedter/pcap-hunter:<ver>`, using `PCAP_HUNTER_IMAGE` with the existing compose file, verifying the
  attestation with `gh attestation verify` / cosign. Don't edit README (report the link to add).
