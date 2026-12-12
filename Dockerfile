# syntax=docker/dockerfile:1.7
FROM cgr.dev/chainguard/wolfi-base@sha256:dbcc3a4a3b1b9e68420a4742940aa6267c97e61811736a5fef0918a06ade1827 AS os-bootstrap
# Bootstrap a consistent, signature-verified public Wolfi root filesystem.
# The bootstrap image and its vendor package repository do not enter runtime.
# WOLFI_TOOLCHAIN_ID is the sha256 of one Wolfi APKINDEX. CI resolves it before
# the build; fetch_wolfi_snapshot.sh downloads that index once, checks the pin
# and the Wolfi signature, and stores every package the later stages install.
# Those stages mount the directory read-only and pass --no-network, so a new
# live index cannot change the solve. The id is still part of the layer key:
# a cache hit cannot reuse packages resolved from another index. "unpinned"
# keeps local builds working and still freezes the index seen at the start.
# WOLFI_APK_ARCH defaults to BuildKit's TARGETARCH, so a plain local build
# works on amd64 and arm64 hosts. The helper scripts map amd64 to x86_64 and
# arm64 to aarch64, reject anything else, and still require the result to
# match the container's own apk arch. CI and release pass the apk name.
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG TARGETARCH
ARG WOLFI_APK_ARCH=${TARGETARCH}
# The snapshot helpers and package lists stay in this stage under /wolfi-build.
# Later stages bind-mount them read-only, so no image layer after this one
# carries them. Each package list is resolved into a variable first: a command
# substitution used as an argument hides its exit status, and `apk add` with no
# arguments succeeds. The assignment's status stops the RUN on a missing list.
# `--` ends apk's options, so no package word can be read as one.
# wolfi-build-pin records the build argument beside the captured index id so
# verify_runtime.py can tell a pinned image from an unpinned local build.
COPY docker/verify_wolfi_toolchain.sh /wolfi-build/verify_wolfi_toolchain.sh
COPY docker/fetch_wolfi_snapshot.sh /wolfi-build/fetch_wolfi_snapshot.sh
COPY docker/wolfi-packages/ /wolfi-build/wolfi-packages/
RUN chmod 755 /wolfi-build/verify_wolfi_toolchain.sh /wolfi-build/fetch_wolfi_snapshot.sh \
 && sh /wolfi-build/fetch_wolfi_snapshot.sh fetch "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" /wolfi-snapshot /wolfi-build/wolfi-packages \
 && printf '%s\n' /wolfi-snapshot > /tmp/bootstrap-repos \
 && printf '%s\n' /usr/local/wolfi-snapshot > /tmp/runtime-repos \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && pkgs=$(sh /wolfi-build/fetch_wolfi_snapshot.sh words /wolfi-build/wolfi-packages bootstrap) \
 && apk --root /rootfs --initdb --no-cache --no-network --keys-dir /tmp/wolfi-keys --repositories-file /tmp/bootstrap-repos add -- $pkgs \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && mkdir -p /rootfs/etc/apk/keys /rootfs/usr/share/pcap-hunter \
 && cp /tmp/wolfi-keys/wolfi-signing.rsa.pub /rootfs/etc/apk/keys/ \
 && cp /tmp/runtime-repos /rootfs/etc/apk/repositories \
 && cp /wolfi-snapshot/resolved-packages.txt /rootfs/usr/share/pcap-hunter/wolfi-resolved-packages.txt \
 && cp /wolfi-snapshot/toolchain-id /rootfs/usr/share/pcap-hunter/wolfi-toolchain-id \
 && printf '%s\n' "$WOLFI_TOOLCHAIN_ID" > /rootfs/usr/share/pcap-hunter/wolfi-build-pin

FROM scratch AS os-base
COPY --from=os-bootstrap /rootfs/ /

FROM os-base AS native-base
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG TARGETARCH
ARG WOLFI_APK_ARCH=${TARGETARCH}
RUN --network=none --mount=type=bind,from=os-bootstrap,source=/wolfi-snapshot,target=/usr/local/wolfi-snapshot,ro \
    --mount=type=bind,from=os-bootstrap,source=/wolfi-build,target=/wolfi-build,ro \
    sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && pkgs=$(sh /wolfi-build/fetch_wolfi_snapshot.sh words /wolfi-build/wolfi-packages native-base) \
 && apk update --no-network && apk upgrade --no-network && apk add --no-cache --no-network -- $pkgs \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk list --installed

FROM native-base AS zeek-builder
ARG TARGETARCH
ARG ZEEK_BUILD_JOBS=2
ARG WOLFI_TOOLCHAIN_ID=unpinned
RUN curl -fsSL https://download.zeek.org/zeek-9.0.1.tar.gz -o /tmp/zeek.tar.gz \
 && echo 'fbee2eb5ee6ebd64ef0db830fbb9fa1d702d58807643c719e8338a59329197f2  /tmp/zeek.tar.gz' | sha256sum -c - \
 && tar -xzf /tmp/zeek.tar.gz -C /tmp
# The mount id includes the toolchain snapshot so incremental objects from an
# older compiler cannot be reused after the APKINDEX changes.
RUN --mount=type=cache,id=pcap-zeek-9.0.1-${TARGETARCH}-${WOLFI_TOOLCHAIN_ID},target=/tmp/zeek-build,sharing=locked \
 cmake -S /tmp/zeek-9.0.1 -B /tmp/zeek-build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/zeek -DCARES_ROOT_DIR=/usr -DCARES_LIBRARIES=/usr/lib/libcares.so \
 -DENABLE_ZEEK_UNIT_TESTS=OFF -DINSTALL_AUX_TOOLS=OFF -DINSTALL_BTEST=OFF -DINSTALL_BTEST_PCAPS=OFF -DINSTALL_ZEEKCTL=OFF -DINSTALL_ZEEK_CLIENT=OFF -DINSTALL_ZKG=OFF \
 && cmake --build /tmp/zeek-build --target zeek_autogen_files --parallel "$ZEEK_BUILD_JOBS" \
 && cmake --build /tmp/zeek-build --parallel "$ZEEK_BUILD_JOBS" \
 && cmake --install /tmp/zeek-build

FROM native-base AS wireshark-builder
RUN curl -fsSL https://www.wireshark.org/download/src/all-versions/wireshark-5.0.0.tar.xz -o /tmp/wireshark.tar.xz \
 && echo '59d896be406d75f1d2e43d461f9804ffcba6218242a8a1fd4bb2cfda3f1e2b8a  /tmp/wireshark.tar.xz' | sha256sum -c - \
 && tar -xJf /tmp/wireshark.tar.xz -C /tmp \
 && cmake -S /tmp/wireshark-5.0.0 -B /tmp/wireshark-build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/wireshark -DCMAKE_INSTALL_LIBDIR=lib \
 -DBUILD_wireshark=OFF -DBUILD_tshark=ON -DBUILD_dumpcap=OFF -DBUILD_extcap=OFF -DENABLE_LTO=OFF -DENABLE_DOCS=OFF -DBUILD_TESTING=OFF \
 && cmake --build /tmp/wireshark-build --parallel 2 \
 && cmake --install /tmp/wireshark-build

FROM native-base AS python-builder
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG TARGETARCH
ARG WOLFI_APK_ARCH=${TARGETARCH}
RUN --network=none --mount=type=bind,from=os-bootstrap,source=/wolfi-snapshot,target=/usr/local/wolfi-snapshot,ro \
    --mount=type=bind,from=os-bootstrap,source=/wolfi-build,target=/wolfi-build,ro \
    sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && pkgs=$(sh /wolfi-build/fetch_wolfi_snapshot.sh words /wolfi-build/wolfi-packages python-builder) \
 && apk add --no-cache --no-network -- $pkgs \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
WORKDIR /w
COPY requirements.lock requirements-test.lock requirements-build.lock ./
RUN python3.13 -m venv --without-pip /opt/venv \
 && python3.13 -m pip --python /opt/venv/bin/python install --no-cache-dir --require-hashes -r requirements-build.lock \
 && python3.13 -m pip --python /opt/venv/bin/python install --no-cache-dir --require-hashes -r requirements.lock \
 && python3.13 -m pip --python /opt/venv/bin/python uninstall -y setuptools wheel uv

FROM node:22-trixie-slim@sha256:2117f713a417f3aff682ac8f5bc2ebbdf1beed51f36e67ab1e0fd3866b6d2d8f AS web-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/index.html web/vite.config.mjs ./
COPY web/src/ ./src/
COPY web/public/ ./public/
RUN npm run build:web

FROM os-base AS runtime-base
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG TARGETARCH
ARG WOLFI_APK_ARCH=${TARGETARCH}
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
 PYTHONPATH=/app \
 PATH="/opt/venv/bin:/opt/zeek/bin:/opt/wireshark/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
 LD_LIBRARY_PATH="/opt/zeek/lib:/opt/zeek/lib64:/opt/wireshark/lib"
RUN --network=none --mount=type=bind,from=os-bootstrap,source=/wolfi-snapshot,target=/usr/local/wolfi-snapshot,ro \
    --mount=type=bind,from=os-bootstrap,source=/wolfi-build,target=/wolfi-build,ro \
    sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && pkgs=$(sh /wolfi-build/fetch_wolfi_snapshot.sh words /wolfi-build/wolfi-packages runtime-base) \
 && apk update --no-network && apk upgrade --no-network && apk add --no-cache --no-network -- $pkgs \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
FROM runtime-base AS native-runtime
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG TARGETARCH
ARG WOLFI_APK_ARCH=${TARGETARCH}
COPY --from=python-builder /opt/venv /opt/venv
COPY --from=zeek-builder /opt/zeek /opt/zeek
COPY --from=wireshark-builder /opt/wireshark /opt/wireshark
# Resolve the parser ABIs from the corresponding signed library packages. The browser removal
# dropped the transitive provider that used to satisfy libzstd.so.1 for tshark and zeek.
RUN --network=none --mount=type=bind,from=os-bootstrap,source=/wolfi-snapshot,target=/usr/local/wolfi-snapshot,ro \
    --mount=type=bind,from=os-bootstrap,source=/wolfi-build,target=/wolfi-build,ro \
    sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && pkgs=$(sh /wolfi-build/fetch_wolfi_snapshot.sh words /wolfi-build/wolfi-packages native-runtime) \
 && apk add --no-cache --no-network -- $pkgs \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
COPY --from=wireshark-builder /tmp/wireshark-5.0.0/COPYING /usr/share/licenses/pcap-hunter/tshark-COPYING
COPY --from=zeek-builder /tmp/zeek-9.0.1/COPYING /usr/share/licenses/pcap-hunter/zeek-COPYING
FROM native-runtime AS runtime
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG TARGETARCH
ARG WOLFI_APK_ARCH=${TARGETARCH}
USER root
# Removing /app/app lets this stage lay the application over a native image
# built earlier. That image must still carry the Wolfi snapshot record with a
# wolfi-build-pin equal to this build's WOLFI_TOOLCHAIN_ID, or verify_runtime.py
# below fails.
RUN --network=none --mount=type=bind,from=os-bootstrap,source=/wolfi-snapshot,target=/usr/local/wolfi-snapshot,ro \
    --mount=type=bind,from=os-bootstrap,source=/wolfi-build,target=/wolfi-build,ro \
    sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk update --no-network && apk upgrade --no-network \
 && pkgs=$(sh /wolfi-build/fetch_wolfi_snapshot.sh words /wolfi-build/wolfi-packages runtime) \
 && apk add --no-cache --no-network -- $pkgs \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk list --installed \
 && rm -rf /app/app
WORKDIR /app
COPY app/ ./app/
COPY config/detection-profiles/ ./config/detection-profiles/
COPY docker/verify_runtime.py docker/native-components.json /usr/share/pcap-hunter/
COPY --from=web-builder /web/dist/client/ ./app/web/static/
RUN ln -sf /opt/wireshark/bin/tshark /usr/bin/tshark \
 && if ! id runner >/dev/null 2>&1; then addgroup -g 1000 runner && adduser -D -u 1000 -G runner -h /home/runner runner; fi \
 && test "$(id -u runner)" = 1000 && test "$(id -g runner)" = 1000 \
 && mkdir -p /data /app/data /app/upload-tmp /agent-inbox /agent-results /job-input-staging /home/runner/.pcap-hunter-keys \
 && chown -R runner:runner /app /data /agent-inbox /agent-results /job-input-staging /home/runner/.pcap-hunter-keys \
 && chmod 0700 /app/upload-tmp /job-input-staging /home/runner/.pcap-hunter-keys \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} +
# The build argument is the pin this image must carry: "unpinned" only for a
# local build. CI and release run the verifier again with their resolved pin.
RUN python /usr/share/pcap-hunter/verify_runtime.py --wolfi-pin "$WOLFI_TOOLCHAIN_ID"
USER runner
EXPOSE 8000 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PCAP_HUNTER_HEALTH_PORT','8501')+'/healthz', timeout=3)"]
CMD ["uvicorn", "app.web.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8501"]

FROM runtime AS test
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG TARGETARCH
ARG WOLFI_APK_ARCH=${TARGETARCH}
USER root
RUN --network=none --mount=type=bind,from=os-bootstrap,source=/wolfi-snapshot,target=/usr/local/wolfi-snapshot,ro \
    --mount=type=bind,from=os-bootstrap,source=/wolfi-build,target=/wolfi-build,ro \
    sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && pkgs=$(sh /wolfi-build/fetch_wolfi_snapshot.sh words /wolfi-build/wolfi-packages test) \
 && apk add --no-cache --no-network -- $pkgs \
 && sh /wolfi-build/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
COPY requirements-test.lock /tmp/requirements-test.lock
RUN /usr/bin/python3.13 -m pip --python /opt/venv/bin/python install --no-cache-dir --require-hashes -r /tmp/requirements-test.lock
COPY --chown=runner:runner .dockerignore Dockerfile docker-compose.yml pyproject.toml Makefile ./
COPY --chown=runner:runner README.md CHANGELOG.md LICENSE ./
COPY --chown=runner:runner docs/ ./docs/
COPY --chown=runner:runner requirements*.txt requirements*.lock ./
COPY --chown=runner:runner web/package.json ./web/package.json
COPY --chown=runner:runner web/package-lock.json ./web/package-lock.json
# The report-language tests check the settings screen offers the languages the backend handles.
COPY --chown=runner:runner web/src/features/settings/LlmSettings.jsx ./web/src/features/settings/LlmSettings.jsx
# The privacy evidence tests check the web fixtures match what the evidence store writes.
COPY --chown=runner:runner web/tests-unit/fixtures/ ./web/tests-unit/fixtures/
COPY --chown=runner:runner tests/ ./tests/
COPY --chown=runner:runner docker/ ./docker/
# Corpus, benchmark and release-tagging tests import these helpers and read the release workflow.
COPY --chown=runner:runner scripts/ ./scripts/
COPY --chown=runner:runner .github/workflows/ ./.github/workflows/
USER runner
CMD ["sh", "-c", "ruff format --check app tests docker scripts && ruff check app tests docker scripts && python -m pytest tests/ -q --cov=app --cov-fail-under=66"]
