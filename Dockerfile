# syntax=docker/dockerfile:1.7
FROM cgr.dev/chainguard/wolfi-base@sha256:dbcc3a4a3b1b9e68420a4742940aa6267c97e61811736a5fef0918a06ade1827 AS os-bootstrap
# Bootstrap a consistent, signature-verified public Wolfi root filesystem.
# The bootstrap image and its vendor package repository do not enter runtime.
# WOLFI_TOOLCHAIN_ID is the sha256 of the arch's live APKINDEX. CI resolves it
# before the build; each apk RUN references it so a cache hit cannot reuse
# packages resolved from an older index. The default keeps local builds working.
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG WOLFI_APK_ARCH=x86_64
COPY docker/verify_wolfi_toolchain.sh /tmp/verify_wolfi_toolchain.sh
RUN apk add --no-cache curl \
 && sh /tmp/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && mkdir -p /tmp/wolfi-keys /rootfs \
 && curl -fsSL https://packages.wolfi.dev/os/wolfi-signing.rsa.pub -o /tmp/wolfi-keys/wolfi-signing.rsa.pub \
 && echo 'f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc  /tmp/wolfi-keys/wolfi-signing.rsa.pub' | sha256sum -c - \
 && echo 'https://packages.wolfi.dev/os' > /tmp/wolfi-repositories \
 && apk --root /rootfs --initdb --no-cache --keys-dir /tmp/wolfi-keys --repositories-file /tmp/wolfi-repositories add wolfi-baselayout ca-certificates-bundle apk-tools busybox \
 && sh /tmp/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && mkdir -p /rootfs/etc/apk/keys /rootfs/usr/local/bin \
 && cp /tmp/wolfi-keys/wolfi-signing.rsa.pub /rootfs/etc/apk/keys/ \
 && cp /tmp/wolfi-repositories /rootfs/etc/apk/repositories \
 && cp /tmp/verify_wolfi_toolchain.sh /rootfs/usr/local/bin/verify_wolfi_toolchain.sh

FROM scratch AS os-base
COPY --from=os-bootstrap /rootfs/ /

FROM os-base AS native-base
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG WOLFI_APK_ARCH=x86_64
RUN sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk update && apk upgrade && apk add --no-cache build-base cmake ninja bison flex flex-dev linux-headers git curl pkgconf python-3.13 python-3.13-dev 'libpcap-dev>=1.10.7' openssl-dev zlib-dev glib-dev libgcrypt-dev pcre2-dev 'c-ares-dev>=1.34.9' 'libxml2-dev>=2.15.4-r1' nghttp2-dev lz4-dev zstd-dev libmaxminddb-dev speexdsp-dev zeromq-dev \
 && sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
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
ARG WOLFI_APK_ARCH=x86_64
RUN sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk add --no-cache py3.13-pip \
 && sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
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
ARG WOLFI_APK_ARCH=x86_64
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
 PYTHONPATH=/app \
 PATH="/opt/venv/bin:/opt/zeek/bin:/opt/wireshark/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
 LD_LIBRARY_PATH="/opt/zeek/lib:/opt/zeek/lib64:/opt/wireshark/lib"
RUN sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk update && apk upgrade && apk add --no-cache python-3.13 pango cairo font-opensans 'libpcap>=1.10.7' libstdc++ openssl zlib glib libgcrypt pcre2 'c-ares>=1.34.9' 'libxml2>=2.15.4-r1' libxslt nghttp2 lz4 zstd libmaxminddb speexdsp zeromq \
 && sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
FROM runtime-base AS native-runtime
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG WOLFI_APK_ARCH=x86_64
COPY --from=python-builder /opt/venv /opt/venv
COPY --from=zeek-builder /opt/zeek /opt/zeek
COPY --from=wireshark-builder /opt/wireshark /opt/wireshark
# Resolve the parser ABIs from the corresponding signed library packages. The browser removal
# dropped the transitive provider that used to satisfy libzstd.so.1 for tshark and zeek.
RUN sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk add --no-cache so:liblz4.so.1 so:libzstd.so.1 \
 && sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
COPY --from=wireshark-builder /tmp/wireshark-5.0.0/COPYING /usr/share/licenses/pcap-hunter/tshark-COPYING
COPY --from=zeek-builder /tmp/zeek-9.0.1/COPYING /usr/share/licenses/pcap-hunter/zeek-COPYING
FROM native-runtime AS runtime
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG WOLFI_APK_ARCH=x86_64
USER root
# Replacing the application also supports a previously verified native image context.
RUN sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk update && apk upgrade \
 && apk add --no-cache 'python-3.13>=3.13.18_git20261030-r0' 'py3-pip-wheel>=26.2.2-r2' \
 && sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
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
RUN python /usr/share/pcap-hunter/verify_runtime.py
USER runner
EXPOSE 8000 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PCAP_HUNTER_HEALTH_PORT','8501')+'/healthz', timeout=3)"]
CMD ["uvicorn", "app.web.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8501"]

FROM runtime AS test
ARG WOLFI_TOOLCHAIN_ID=unpinned
ARG WOLFI_APK_ARCH=x86_64
USER root
RUN sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH" \
 && apk add --no-cache py3.13-pip \
 && sh /usr/local/bin/verify_wolfi_toolchain.sh "$WOLFI_TOOLCHAIN_ID" "$WOLFI_APK_ARCH"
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
