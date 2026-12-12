# =============================================================================
# ParallaxCRS patcher: the run module
# =============================================================================
# Receives PoVs, generates patches with Claude Code, and validates them through
# libCRS (builds and tests run in the framework's sidecars).
#
# Builds FROM the framework-provided base_runner_image, as the finder's runner
# does, so the target's harness binaries load here: the patcher replays PoVs
# locally to triage, cluster and map them and to run the neighbours gate. On
# a mismatched base OS a harness can fail to start (e.g. mosquitto's, built
# against OpenSSL 1.1 on Ubuntu 20.04, cannot load on 22.04), and local triage
# would then see no crash.
# =============================================================================

# Injected by `oss-crs run` from the target's base_os_version; the default keeps
# the Dockerfile buildable standalone.
ARG base_runner_image=gcr.io/oss-fuzz-base/base-runner:latest
FROM ${base_runner_image}

# Declared by the framework template (unused here, but avoids build-arg warnings).
ARG target_base_image
ARG crs_version

ENV DEBIAN_FRONTEND=noninteractive
# Some base-runner OSes mark system Python as externally managed (PEP 668);
# we pip-install our packages system-wide, so opt out globally.
ENV PIP_BREAK_SYSTEM_PACKAGES=1

# The base-runner ships Python 3 (>= 3.10 on current images) and pip.
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates gnupg git rsync \
    && { apt-get install -y --no-install-recommends xxd \
         || apt-get install -y --no-install-recommends vim-common; } \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -c 'import sys; assert sys.version_info >= (3, 10), sys.version'

# Node.js + Claude Code CLI (pinned: .claude.json schema changes across versions)
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
ARG CLAUDE_CODE_CLI_VERSION=2.1.285
RUN npm install -g --include=optional @anthropic-ai/claude-code@${CLAUDE_CODE_CLI_VERSION} \
    && cd /usr/lib/node_modules/@anthropic-ai/claude-code \
    && (ls node_modules/@anthropic-ai/claude-code-linux-x64 >/dev/null 2>&1 \
        || npm install --no-save @anthropic-ai/claude-code-linux-x64@${CLAUDE_CODE_CLI_VERSION}) \
    && node install.cjs \
    && claude --version

# Git config
RUN git config --global user.email "crs@oss-crs.dev" \
    && git config --global user.name "OSS-CRS Patcher" \
    && git config --global --add safe.directory '*'

# Install libCRS (CLI + Python package)
COPY --from=libcrs . /libCRS
RUN pip3 install /libCRS \
    && python3 -c "from libCRS.base import DataType; print('libCRS OK')"

# cc-fuzzer-core 1.0.0 from its public source (github.com/cloudripper/cc-fuzzer),
# at its v1.0.0 release tag.
ARG CC_FUZZER_PIP="cc-fuzzer-core @ git+https://github.com/cloudripper/cc-fuzzer@v1.0.0"
RUN pip3 install --no-cache-dir "$CC_FUZZER_PIP" && cc-fuzzer --version
# The cc-fuzzer-crc adapter, from ParallaxCRS's v1.0.0 release
# (github.com/cloudripper/parallax-crs, crs/cc-fuzzer-crc).
# crc-patch-{build,pov,test,validate} and crc-gate-hook land on PATH for
# crs.check_patch and the Claude hook.
ARG CRC_ADAPTER_PIP="cc-fuzzer-crc @ git+https://github.com/cloudripper/parallax-crs@v1.0.0#subdirectory=crs/cc-fuzzer-crc"
RUN pip3 install --no-cache-dir "$CRC_ADAPTER_PIP" \
    && for c in crc-patch-build crc-patch-pov crc-patch-test crc-patch-validate crc-gate-hook; do \
         command -v "$c" || { echo "missing: $c" >&2; exit 1; }; \
       done

# Install the patcher package and agents.
COPY pyproject.toml /opt/crs-patcher-claude-code/pyproject.toml
COPY patcher.py /opt/crs-patcher-claude-code/patcher.py
COPY agents/ /opt/crs-patcher-claude-code/agents/
RUN pip3 install /opt/crs-patcher-claude-code

CMD ["run_patcher"]
