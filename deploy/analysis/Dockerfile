# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

FROM node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298
COPY --from=ghcr.io/astral-sh/uv:0.9.13@sha256:f07d1bf7b1fb4b983eed2b31320e25a2a76625bdf83d5ff0208fe105d4d8d2f5 /uv /usr/local/bin/uv

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv git ca-certificates xz-utils \
    && rm -rf /var/lib/apt/lists/*

ENV UV_TOOL_DIR=/opt/uv-tools \
    UV_TOOL_BIN_DIR=/usr/local/bin \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    QLTY_TELEMETRY=off \
    npm_config_update_notifier=false

RUN --mount=type=cache,id=ocr-analysis-uv,target=/root/.cache/uv \
    uv tool install --python /usr/bin/python3 semgrep==1.190.0 \
    && uv tool install --python /usr/bin/python3 ruff==0.14.14

RUN npm install --global --ignore-scripts --no-audit --no-fund \
       jscpd@5.4.3 dependency-cruiser@18.9.1 knip@6.56.2 \
       eslint@10.10.0 eslint-plugin-sonarjs@4.2.3 \
       typescript@6.0.3 vue-tsc@3.3.11 oxlint@1.82.0

ARG TARGETARCH
RUN TARGETARCH="$TARGETARCH" python3 - <<'PY'
import hashlib
import io
import os
import pathlib
import tarfile
import urllib.request

assets = {
    "amd64": ("x86_64", "a1b7a4707d880030b22c4715e3a33b2e4cfe4b2ecb7e0620d4c7269dec92aeb8"),
    "arm64": ("aarch64", "67eb0deb1f5d2de8b47a1b41957a060fd606f4cd546da306b52d38ff6fb2da5e"),
}
machine, digest = assets[os.environ["TARGETARCH"]]
url = f"https://github.com/qltysh/qlty/releases/download/v0.659.0/qlty-{machine}-unknown-linux-gnu.tar.xz"
with urllib.request.urlopen(url, timeout=60) as response:
    archive = response.read(32 << 20)
assert hashlib.sha256(archive).hexdigest() == digest
with tarfile.open(fileobj=io.BytesIO(archive), mode="r:xz") as tar:
    matches = [entry for entry in tar.getmembers() if entry.isfile() and pathlib.PurePosixPath(entry.name).name == "qlty"]
    assert len(matches) == 1 and matches[0].size < 128 << 20
    with tar.extractfile(matches[0]) as source:
        binary = source.read((128 << 20) + 1)
path = pathlib.Path("/usr/local/bin/qlty")
path.write_bytes(binary)
path.chmod(0o755)
PY

RUN uv pip install --python /usr/bin/python3 --target /opt/ocr/parsers --only-binary :all: \
    tree-sitter==0.25.2 tree-sitter-rust==0.24.0 tree-sitter-go==0.25.0 \
    tree-sitter-java==0.23.5 tree-sitter-dart==0.1.0 tree-sitter-python==0.25.0 \
    tree-sitter-javascript==0.25.0 tree-sitter-typescript==0.23.2
COPY fact_sources.py source_facts.py rust_facts.py go_java_facts.py python_dart_facts.py web_facts.py /opt/ocr/
COPY locale-facts.cjs /opt/ocr/locale-facts.cjs
USER 65534:65534
WORKDIR /workspace
ENTRYPOINT []
CMD ["qlty", "--version"]
