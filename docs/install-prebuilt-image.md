# Install the prebuilt PCAP Hunter image

Release tags beginning with `v` publish one GHCR image for Linux amd64 and arm64. The release workflow builds on native runners, runs the same container acceptance controls as CI, checks the runtime with Trivy, and publishes only after those checks pass. A CycloneDX SBOM is attested for each platform image; the multi-platform image and both platform images have SLSA provenance attestations.

## Pull and start

Use the Compose file from the same release tag as the image. Replace `vX.Y.Z` with a published release tag (for example, the tag shown on the GitHub Releases page). The GHCR package must be public for anonymous pulls; if this is the first publication and a pull is denied, ask the maintainer to set the package visibility to public.

On Linux, the container runs as unprivileged `uid 1000` (`gid 1000`), so make sure `./data` (or `PCAP_HUNTER_DATA_BIND`) exists and is writable by `uid 1000` before starting Compose — if your host UID is not `1000`, run a privileged ownership change such as `mkdir -p ./data && sudo chown -R 1000:1000 ./data` (or grant equivalent write access for `uid 1000` on that bind path). The jobs service and the separate agent launcher both need access to the Docker socket, so Compose requires `DOCKER_GID`, the socket's group as containers see it, and refuses to start without it. The `export DOCKER_GID=…` line below asks the pulled image for that group (`0` on Docker Desktop). Keep the variable set for later `docker compose` commands.

```bash
git clone https://github.com/ninedter/pcap-hunter.git
cd pcap-hunter
git fetch --tags
VERSION=vX.Y.Z
git checkout "$VERSION"
export PCAP_HUNTER_IMAGE="ghcr.io/ninedter/pcap-hunter:$VERSION"
docker pull "$PCAP_HUNTER_IMAGE"
export DOCKER_GID="$(docker run --rm --pull never --network none -v /var/run/docker.sock:/var/run/docker.sock:ro "$PCAP_HUNTER_IMAGE" python -c 'import os, sys; print(os.stat(sys.argv[1]).st_gid)' /var/run/docker.sock)"
docker compose pull
docker compose up -d --no-build
curl -fsS http://127.0.0.1:8501/healthz
```

Open <http://127.0.0.1:8501>. Compose uses `PCAP_HUNTER_IMAGE` for the UI, API, jobs service (`pcap-hunter-jobs`), and agent worker. Keep that variable set for subsequent `docker compose` commands; `--no-build` ensures Compose does not compile Zeek or TShark locally. Case data lives on the data bind (`./data` by default), and saved settings live in `pcap-hunter-home`, with their encryption key in the separate `pcap-hunter-config-keys` volume. Before backing up or restoring, suspend submissions and keep the API broker (`pcap-hunter-api`) and agent launcher (`pcap-hunter-agent-worker`) running until all queued and running agent jobs reach `done`, `failed`, or `cancelled`. This gives the broker time to save successful results to SQLite. Then stop the UI, API, launcher, and any other writers. Let `pcap-hunter-jobs` drain and stop. Back up the data bind and both volumes together. Restore them before restarting any writers. Compose enables `PCAP_HUNTER_PRESERVE_SAVED_DATA=1`, which guards only saved-case expiry in API hourly GC (persisted case evidence stays in SQLite, while isolated jobs discard full Zeek logs on completion and raw captures and carved directories follow their own TTLs). The hourly GC sweep for old uploads, cached PDFs, and finished jobs runs only inside `pcap-hunter-api`. If you override `PCAP_HUNTER_CARVED_TTL_DAYS`, set the same value on `pcap-hunter-api` and `pcap-hunter-jobs`.

Each capture analysis defaults to a disposable network-disabled container. The UI, API and parsers do not receive the Docker socket. Allow disk space for one active capture snapshot per job in `pcap-hunter-job-input-staging`. Bounded parser results use the `pcap-hunter-job-staging` tmpfs volume. Both volumes hold temporary data. Use Docker Engine API 1.47 or newer with its default seccomp profile. [Jobs service configuration](../README.md#running-the-jobs-service)

Back up case data and configuration before upgrading. SQLite migrations run automatically when the upgraded services start.

## Verify the published image

Install Docker Buildx, `jq`, and GitHub CLI (`gh`), then sign in with `gh auth login`. GitHub's [attestation verification guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) describes registry authentication if your CLI requires it.

```bash
docker buildx imagetools inspect "$PCAP_HUNTER_IMAGE"
gh attestation verify "oci://$PCAP_HUNTER_IMAGE" \
  -R ninedter/pcap-hunter \
  --signer-workflow ninedter/pcap-hunter/.github/workflows/release.yml

for arch in amd64 arm64; do
  digest=$(docker buildx imagetools inspect --raw "$PCAP_HUNTER_IMAGE" |
    jq -r --arg arch "$arch" \
      '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest')
  test "$digest" != null && test -n "$digest"
  gh attestation verify "oci://ghcr.io/ninedter/pcap-hunter@$digest" \
    -R ninedter/pcap-hunter \
    --signer-workflow ninedter/pcap-hunter/.github/workflows/release.yml \
    --predicate-type https://cyclonedx.org/bom
done
```

The first verification checks the multi-platform manifest's SLSA provenance. The loop verifies the signed CycloneDX SBOM for each platform digest. The release workflow also uploads the full per-platform SBOM and Trivy results as Actions artifacts for 14 days. To pin an installation to the exact manifest after inspection, set `PCAP_HUNTER_IMAGE=ghcr.io/ninedter/pcap-hunter@sha256:<manifest-digest>` and run `docker compose up -d --no-build` again.

Stable releases move the `MAJOR.MINOR` and `latest` aliases when they are the newest eligible release. Prereleases receive only their full `vMAJOR.MINOR.PATCH-suffix` tag.
