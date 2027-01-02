# syntax=docker/dockerfile:1
ARG PYTHON_IMAGE=python:3.12-slim-bookworm
ARG NATIVE_TOOL_IMAGE=scratch
FROM ${PYTHON_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN groupadd --gid 10001 platform && useradd --uid 10001 --gid platform --create-home platform
COPY requirements.lock pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.lock
COPY sovite ./sovite
COPY scripts ./scripts
RUN pip install --no-deps --no-cache-dir . && mkdir -p /state /workspaces && chown -R 10001:10001 /state /workspaces
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["sovite"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]

# Optional provider tool supplies. The default and Codex targets do not
# depend on this stage; each selected target verifies one immutable input.
FROM ${NATIVE_TOOL_IMAGE} AS native-tool-supply
FROM runtime AS native-tool-runtime
USER root
ARG NATIVE_TOOL_IMAGE
ARG NATIVE_TOOL_VERSION
COPY --from=native-tool-supply /nix/store/ /nix/store/
COPY deploy/native_tool_supply.py /usr/local/libexec/sovite/native_tool_supply.py

FROM native-tool-runtime AS native-claude
RUN --mount=type=bind,from=native-tool-supply,target=/native-tool-source,ro \
    python /usr/local/libexec/sovite/native_tool_supply.py install --image "$NATIVE_TOOL_IMAGE" --kind native-claude --version "$NATIVE_TOOL_VERSION" --source-root /native-tool-source
LABEL io.sovite.harness.kind="native-claude" io.sovite.harness.tool-image="$NATIVE_TOOL_IMAGE" io.sovite.harness.tool-version="$NATIVE_TOOL_VERSION"
USER 10001:10001
RUN --network=none python /usr/local/libexec/sovite/native_tool_supply.py probe --kind native-claude --version "$NATIVE_TOOL_VERSION"
CMD ["worker"]

FROM native-tool-runtime AS native-opencode
RUN --mount=type=bind,from=native-tool-supply,target=/native-tool-source,ro \
    python /usr/local/libexec/sovite/native_tool_supply.py install --image "$NATIVE_TOOL_IMAGE" --kind native-opencode --version "$NATIVE_TOOL_VERSION" --source-root /native-tool-source
LABEL io.sovite.harness.kind="native-opencode" io.sovite.harness.tool-image="$NATIVE_TOOL_IMAGE" io.sovite.harness.tool-version="$NATIVE_TOOL_VERSION"
USER 10001:10001
RUN --network=none python /usr/local/libexec/sovite/native_tool_supply.py probe --kind native-opencode --version "$NATIVE_TOOL_VERSION"
CMD ["worker"]

FROM node:24-bookworm-slim AS codex-package
ARG CODEX_VERSION=0.163.0
RUN npm install --global --ignore-scripts @openai/codex@${CODEX_VERSION}

# Dedicated, cgroup-limited development worker. Supply the same immutable
# Claude tool image and version as for native-claude.
FROM native-claude AS coordinator-session
USER root
RUN apt-get update && apt-get install --no-install-recommends -y ca-certificates git bubblewrap libstdc++6 libatomic1 && rm -rf /var/lib/apt/lists/*
COPY --from=codex-package /usr/local/bin/node /usr/local/bin/node
COPY --from=codex-package /usr/local/lib/node_modules/@openai /usr/local/lib/node_modules/@openai
RUN ln -s /usr/local/lib/node_modules/@openai/codex/bin/codex.js /usr/local/bin/codex
ENV SOVITE_COORDINATOR_CONTAINER=1
USER 10001:10001
RUN --network=none git --version && bwrap --help | grep -q -- --size && codex --version && claude --version
CMD ["worker"]

FROM runtime AS native-codex
USER root
# No Debian bubblewrap here: Codex prefers it over its own copy, and it retries
# without /proc (masked in a pod) only when the error names /newroot/proc.
# Debian's 0.12 words that error differently, so every sandboxed command failed.
RUN apt-get update && apt-get install --no-install-recommends -y ca-certificates git libstdc++6 libatomic1 && rm -rf /var/lib/apt/lists/*
COPY --from=codex-package /usr/local/bin/node /usr/local/bin/node
COPY --from=codex-package /usr/local/lib/node_modules/@openai /usr/local/lib/node_modules/@openai
RUN ln -s /usr/local/lib/node_modules/@openai/codex/bin/codex.js /usr/local/bin/codex
USER 10001:10001
RUN --network=none codex --version && ! command -v bwrap && find /usr/local/lib/node_modules/@openai -path '*/codex-resources/bwrap' | grep -q .
CMD ["worker"]
