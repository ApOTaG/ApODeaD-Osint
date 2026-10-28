# syntax=docker/dockerfile:1
# Global build argument (declared before the first FROM so every stage can re-declare it): optional passive local tools.
ARG INSTALL_LOCAL_TOOLS=0
FROM node:22-bookworm-slim AS deps
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# @fix Q1-15 | author: fixer-01 The image runs the standalone server bundle; plain builds keep `next start`.
ENV NEXT_TELEMETRY_DISABLED=1 NEXT_OUTPUT=standalone
RUN npm run build

# @fix U-8 | author: fixer-01
# Optional passive local tools (default OFF): docker build --build-arg INSTALL_LOCAL_TOOLS=1 .
# subfinder and amass are compiled with `go install` at the tags found in the checked-out sources (GOTOOLCHAIN=auto fetches the
# Go version their go.mod asks for). theHarvester is installed with uv at a pinned commit. They only ever run when the app is
# started with ENABLE_LOCAL_BINARIES=1. SpiderFoot is never installed here (see README).
FROM golang:1.24-bookworm AS gotools
ARG INSTALL_LOCAL_TOOLS
ARG SUBFINDER_VERSION=v2.17.0
ARG AMASS_VERSION=v5.1.3
ENV GOTOOLCHAIN=auto GOBIN=/out CGO_ENABLED=0
RUN mkdir -p /out && if [ "$INSTALL_LOCAL_TOOLS" = "1" ]; then \
      go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION} && \
      go install github.com/owasp-amass/amass/v5/cmd/amass@${AMASS_VERSION} && \
      go install github.com/owasp-amass/amass/v5/cmd/amass_engine@${AMASS_VERSION}; \
    fi

FROM node:22-bookworm-slim AS run
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0 DATABASE_PATH=/data/apodead.db
RUN useradd --system --uid 1001 apodead && mkdir -p /data && chown apodead /data
COPY --from=build --chown=apodead /app/.next/standalone ./
COPY --from=build --chown=apodead /app/.next/static ./.next/static
COPY --from=build --chown=apodead /app/public ./public
COPY --from=build --chown=apodead /app/fixtures/demo ./fixtures/demo
# @fix U-8 | author: fixer-01 Local tool binaries live in TOOLS_BIN_DIR (empty unless INSTALL_LOCAL_TOOLS=1), owned by root and
# read-only for the app user.
ARG INSTALL_LOCAL_TOOLS
ARG THEHARVESTER_COMMIT=6790b147f52309e4eee22ed941db1d285ab2ec23
ENV TOOLS_BIN_DIR=/opt/tools_bin UV_PYTHON_INSTALL_DIR=/opt/uv-python
COPY --from=gotools /out/ /opt/tools_bin/
COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /usr/local/bin/uv
# theHarvester lives in a venv under TOOLS_BIN_DIR/venvs/theharvester; the provider runs the venv console script `theHarvester`.
RUN if [ "$INSTALL_LOCAL_TOOLS" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* && \
      uv venv --python 3.14 /opt/tools_bin/venvs/theharvester && \
      uv pip install --python /opt/tools_bin/venvs/theharvester/bin/python "git+https://github.com/laramies/theHarvester@${THEHARVESTER_COMMIT}"; \
    fi && chmod -R go-w /opt/tools_bin
USER apodead
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
