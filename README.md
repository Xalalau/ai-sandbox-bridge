# AI Sandbox Bridge

Self-hosted MCP bridge that gives ChatGPT and other AI agents isolated Linux sandboxes on your own infrastructure.

Run commands, install packages, compile code, automate browsers, transfer files, and host development services. Your AI client handles inference; your server handles execution.

## What you get

- [Sandboxd](https://github.com/bpradana/sandboxd): disposable Linux sandboxes with CPU, RAM, disk, and network limits.
- [FastMCP](https://github.com/jlowin/fastmcp): 53 reviewed tools for execution, files, jobs, services, previews, and snapshots.
- OAuth gateway: authenticated access over HTTPS.
- MinIO: private storage for snapshots and reusable image backups, **not** running sandbox disks.
- [MCP Events](docs/events.md): wake a compatible ChatGPT Work chat or dot when a sandbox job finishes or an agent message arrives.

## Architecture

```mermaid
flowchart TD
    Client["ChatGPT / MCP client"] -->|HTTPS| Firewall["Firewall / WAF<br/>IP, country and route policies"]
    Firewall --> Proxy["Reverse proxy"]

    subgraph Stack["AI Sandbox Bridge — Docker Compose"]
        Gateway["OAuth gateway<br/>Host :8112 → container :8080<br/>Authentication"]
        MCP["FastMCP<br/>Private :8114<br/>28 API tools + 24 custom tools"]
        Daemon["Sandboxd<br/>Private REST :8070<br/>Isolation and resource limits"]
        MinIO[("MinIO :9000<br/>Snapshots and image backups")]
        OAuthData[("OAuth state")]
        Images[("Local base images")]
        State[("Writable sandbox disks")]

        Gateway -->|Internal bearer token| MCP
        MCP -->|REST API + bearer token| Daemon
        Daemon <-->|Private S3 network| MinIO
        Gateway --- OAuthData
        Daemon --- Images
        Daemon --- State

        subgraph Workloads["Isolated Linux workloads"]
            S1["Sandbox A"]
            S2["Sandbox B"]
            S3["Sandbox ..."]
        end
        Daemon --> S1
        Daemon --> S2
        Daemon --> S3
    end

    Proxy --> Gateway
```

The external firewall filters traffic before the reverse proxy and OAuth gateway. The four Compose services run together. Sandboxd executes workloads locally; FastMCP exposes the reviewed tools; the OAuth gateway authenticates clients; MinIO preserves snapshots and promoted-image backups.

Optional application previews use a separate listener (host port `18081` → daemon port `8081`) and their own wildcard HTTPS domain, not the OAuth endpoint.

## Multi-agent orchestration

Multiple AI chats can coordinate tasks, exchange results and work in the same Linux sandbox. Use `agent_invite` to generate a join prompt for each worker.

```mermaid
flowchart TD
    A["AI orchestrator"] <-->|Tasks and results| M["MCP Bridge"]
    M <-->|Webhooks or long polling| B["AI worker 1"]
    M <-->|Webhooks or long polling| C["AI worker 2"]
    M <-->|Commands and files| S["Shared sandbox"]
```

Agents are discovered by sandbox ID. Prefer MCP Events for automatic wake-up on compatible clients; ordinary Chat can use the `agent_wait` long-polling fallback (240 seconds per wait, at most four consecutive empty waits before unregistering). Busy agents retain incoming messages in their durable inbox. Long polling cannot wake a closed chat or interrupt active inference. Registrations also expire after two hours of inactivity or a failed webhook delivery.

[Setup and agent commands](docs/events.md#multi-agent-groups)

## Deploy

Requires a Linux Docker host, Docker Compose, and a reverse proxy with HTTPS. See the [sandboxd requirements](https://github.com/bpradana/sandboxd#requirements).

1. Use [docker-compose.yml](docker-compose.yml) in your stack manager or local deployment.
2. Copy [env.additions](env.additions) into the stack environment or a local `.env` file.
3. Set your credentials and public URL.

```dotenv
# Main deployment settings
APP_API_KEYS=replace-with-a-strong-daemon-api-key
EXTERNAL_URL=https://sandbox.example.com
MCP_API_KEY=replace-with-a-strong-internal-api-key
MCP_OAUTH_PASSWORD=replace-with-a-strong-password
MINIO_ROOT_PASSWORD=replace-with-a-strong-minio-password
NPM_PROXY_IP=192.0.2.10
```

Use unique secrets and replace the example proxy IP with your trusted reverse proxy's address. Set `MCP_OAUTH_BIND_IP` to a private interface reachable by the proxy if it runs on another host.

```sh
docker compose up -d --build
docker compose exec sandboxd-mcp python check_mcp.py
```

Proxy your HTTPS domain to the OAuth gateway (default port `8112`), then connect your MCP client to the configured `EXTERNAL_URL`. Import a base Linux image using the [sandboxd CLI](https://github.com/bpradana/sandboxd) before creating sandboxes.

## Firewall

Place a WAF in front of the HTTPS endpoint and restrict direct access to the origin. Allow browser login only from countries or networks you trust; restrict OAuth back-channel and MCP requests to the client's published egress IPs.

For ChatGPT, use the [official connector IP ranges](https://developers.openai.com/api/docs/guides/ip-addresses), not User-Agent strings as proof of identity. Keep OAuth enabled and rate-limit login and registration requests.

[Cloudflare WAF rules and hardening guide](docs/firewall.md) — includes a deny-by-default rule, IP list setup, country filtering, and validation steps.

## Storage

Docker named volumes are used by default. Set any mount source to an absolute host path to use a bind mount instead.

For easy backup and restoration, keep persistent data on a separate disk. Example paths:

```dotenv
# Persistent data
MINIO_DATA_MOUNT=/srv/ai-sandbox-bridge/minio
OAUTH_DATA_MOUNT=/srv/ai-sandbox-bridge/oauth
SANDBOXD_IMAGES_MOUNT=/srv/ai-sandbox-bridge/images
SANDBOXD_SNAPSHOT_SETTINGS_MOUNT=/srv/ai-sandbox-bridge/snapshot-settings

# Temporary snapshot and restore files (exclude from backups)
SANDBOXD_SNAPSHOT_TMP_MOUNT=/srv/ai-sandbox-bridge/snapshot-tmp

# Optional: relocate disposable sandbox disks
# SANDBOXD_DATA_MOUNT=/srv/ai-sandbox-bridge/state
```

| Mount | Purpose |
|---|---|
| `SANDBOXD_DATA_MOUNT` | Engine state and writable sandbox disks |
| `SANDBOXD_IMAGES_MOUNT` | Local base images |
| `SANDBOXD_SNAPSHOT_TMP_MOUNT` | Temporary snapshot archives |
| `SANDBOXD_SNAPSHOT_SETTINGS_MOUNT` | Cloud-storage settings and encryption key |
| `MINIO_DATA_MOUNT` | Saved snapshots and promoted-image references |
| `OAUTH_DATA_MOUNT` | OAuth keys and authentication state |

Pre-create bind directories. MinIO needs write access as UID/GID `10001:10001`; OAuth needs its runtime user's permissions. Preserve the numeric ownership of existing image files. Never recursively chown the image store.

**MinIO is not required for normal sandbox I/O.** It is used for saving/restoring snapshots, promoting them to reusable images, and recovering promoted images that are missing locally. The bundled MinIO Community release is archived and no longer maintained; keep it private.

When migrating existing volumes, stop the stack and copy the data before switching mounts. See [migration and permissions](docs/operations.md#storage-configuration).

## Configuration

All available deployment defaults are in [env.additions](env.additions).

- Set `SANDBOX_DEFAULT_*` and `SANDBOX_MAX_*` to control resource limits.
- Use `MCP_TOOL_WHITELIST` and `MCP_TOOL_BLACKLIST` to select exposed tools.
- Configure `PREVIEW_BASE_URL` and a separate wildcard HTTPS domain for remote previews, or disable previews with `PREVIEW_ENABLED=false`.
- Set `SANDBOXD_REF` and `SANDBOXD_FASTMCP_REF` to pin upstream and bridge revisions.

## Documentation

- [Operations, migration, previews and security](docs/operations.md)
- [MCP Events setup, job-completion webhooks and security](docs/events.md)
- [Complete tool catalog](docs/operations.md#tool-catalog)
- [Sandboxd documentation](https://github.com/bpradana/sandboxd)

Only the OAuth gateway is published for MCP access. The daemon REST API and MinIO stay private; the MCP adapter has no Docker socket or shared access to sandbox storage.
