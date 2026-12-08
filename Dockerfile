FROM golang:1.26.10-bookworm AS builder

WORKDIR /src
ENV CGO_ENABLED=0
ARG SANDBOXD_REF=main

RUN git clone https://github.com/bpradana/sandboxd.git . \
    && git checkout "$SANDBOXD_REF"

RUN go mod download

RUN mkdir -p /out && \
    go build -trimpath -buildvcs=false \
    -o /out/sandboxdctl ./cmd/cli

FROM debian:bookworm-slim AS daemon

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates tzdata e2fsprogs btrfs-progs && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /out/sandboxdctl /app/sandboxdctl

ENV APP_ENV=production
ENV SANDBOX_STATE_DIR=/var/lib/sandboxd

ENTRYPOINT ["/app/sandboxdctl"]
CMD ["start"]

# Convert the selected revision's Swagger 2.0 spec at build time, not via a public API.
FROM node:24-alpine AS openapi

RUN npm install -g swagger2openapi@7.0.8
COPY --from=builder /src/docs/swagger.json /tmp/swagger.json
RUN swagger2openapi --patch --warnOnly -o /tmp/openapi.json /tmp/swagger.json

FROM python:3.12-slim-bookworm AS mcp

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY mcp/requirements.txt ./
RUN pip install -r requirements.txt
# GNU patch/grep are used only by the test fixture, not on sandbox files at runtime.
RUN apt-get update && apt-get install -y --no-install-recommends patch && rm -rf /var/lib/apt/lists/*
COPY --from=openapi /tmp/openapi.json /app/openapi.json
COPY mcp/ /app/
# Fail the build if schemas, whitelist, binary transfer or MCP tests fail.
RUN python -m unittest -v test_transfer test_whitelist test_extras test_mcp test_events test_agents

RUN mkdir -p /var/lib/sandboxd-mcp/events && chown 65532:65532 /var/lib/sandboxd-mcp/events && chmod 0700 /var/lib/sandboxd-mcp/events

USER 65532:65532
# Fail the build if the non-root runtime cannot create its SQLite event store.
RUN python -c "import sqlite3, tempfile; d = tempfile.TemporaryDirectory(dir='/var/lib/sandboxd-mcp/events'); db = sqlite3.connect(d.name + '/probe.sqlite3'); db.execute('CREATE TABLE probe (id INTEGER)'); db.close(); d.cleanup()"
EXPOSE 8114
CMD ["python", "server.py"]
