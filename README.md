# Sandbox Bridge

Use ChatGPT in your web browser with a general-purpose Linux execution environment on a server **managed by you**. Install and run the command-line tools, compilers, interpreters, browsers, libraries, and development services your work requires, rather than being limited to a fixed catalog of built-in execution tools. Move workload execution, package installation, file processing, and application hosting to infrastructure you control instead of relying on OpenAI-hosted execution environments. ChatGPT still handles conversation and model inference; the sandbox executes the requested workloads, subject to your configured isolation, resource limits, network policy, and MCP client permissions.

Sandbox Bridge is an alternative MCP server for [sandboxd](https://github.com/bpradana/sandboxd) that exposes 28 tools generated from OpenAPI and 15 dedicated Python tools, for a total of 43. The sandboxd daemon remains unmodified and isolated. FastMCP replaces the original Go MCP server, Supergateway, and the aggregator. No Docker socket, sandbox volume sharing, or public file-transfer endpoints are required.

## Architecture

```text
                         ChatGPT / MCP Client
                                  |
                        https://sandbox.example.com
                                  |
                         HTTPS reverse proxy
                                  |
                  +-------------------------------+
                  |       mcp-oauth-gateway       |
                  |       :8112 -> :8080          |
                  |       OAuth authentication    |
                  +---------------+---------------+
                                  | Internal bearer
                                  v
                  +-------------------------------+
                  |    sandboxd-mcp / FastMCP     |
                  |    :8114 / Streamable HTTP    |
                  +---------------+---------------+
                                  |
              +-------------------+-------------------+
              |                                       |
              v                                       v
   +------------------------+              +------------------------+
   | OpenAPI -> MCP tools   |              | Dedicated MCP tools    |
   | 28 whitelisted routes  |              | 15 custom tools        |
   | No admin API           |              | Files, jobs, patches   |
   +-----------+------------+              +-----------+------------+
               |                                       |
               +-------------------+-------------------+
                                   | Private REST + bearer
                                   v
                  +-------------------------------+
                  |       sandboxd / :8070        |
                  |       Linux sandbox engine    |
                  +---------------+---------------+
                                  |                   +--------------------+
                                  +------------------>| MinIO / :9000      |
                                  |   Private S3      | Snapshots / images |
                                  |                   +--------------------+
                    +-------------+-------------+
                    |             |             |
               +---------+   +---------+   +---------+
               | Sandbox |   | Sandbox |   | Sandbox |
               +---------+   +---------+   +---------+
```

- The OAuth gateway is the only published MCP endpoint. FastMCP is reachable only on the internal Docker network.
- The reviewed catalog is deny-by-default; environment variables select exposed tools.
- No public file routes, shared sandbox volume, host shell, or Docker socket.
- Attachment ingress validates HTTPS destinations and pins public DNS addresses.
- Downloads are embedded MCP resources; client support must be tested.
- App previews use a dedicated listener and separate capability URLs. Never use them to bypass authenticated file transfer.
- MinIO is used only as a private object store for filesystem snapshots and the backups behind promoted base images. Running sandboxes use local writable storage, and local base images are stored separately.

## Deployment

The standalone `Dockerfile` contains the `daemon` and `mcp` build targets for a local checkout. The example `docker-compose.yml` is self-contained: its inline Dockerfile clones both source repositories inside the build, using a local build context. This avoids requiring Git support in the Docker builder itself and does not require local source files. Copy the Compose file and configure the variables in [`env.additions`](env.additions) in your stack manager or shell. A physical `.env` file is **not required**; Compose may also read a local `.env` when present. Unset optional daemon variables retain the upstream defaults. The build containers must be able to reach GitHub. The example clones public repositories; private forks require a separate secure build-time authentication setup. Never include tokens in the URL or build configuration.

Set the required values (including a new strong MinIO password):

| Variable | Purpose |
|---|---|
| `APP_API_KEYS` | One or more sandboxd API keys (at least 16 characters each in production). FastMCP uses the first key. |
| `MCP_API_KEY` | Internal bearer token shared by the OAuth gateway and FastMCP. |
| `MCP_OAUTH_PASSWORD` | Password for the OAuth gateway. |
| `EXTERNAL_URL` | Public HTTPS URL of the OAuth endpoint. Replace `https://sandbox.example.com` with your deployment URL. |
| `MCP_OAUTH_BIND_IP` | Host interface to publish the OAuth gateway on. Defaults to `127.0.0.1`; select a private reachable interface if the reverse proxy is elsewhere. |
| `MCP_OAUTH_PORT` | Published OAuth gateway port, default `8112`. Proxy HTTPS requests to this port. |
| `NPM_PROXY_IP` | Trusted reverse proxy address. Set this for your deployment; the example leaves it empty. |
| `HTTP_HOST` / `HTTP_PORT` | Private daemon listener; use `0.0.0.0` and the configured internal port (default `8070`). The host-side REST port is bound to loopback. |
| `MCP_MEMORY_LIMIT` | FastMCP container memory budget (default `1g`). Adjust for file sizes and concurrent requests. |
| `MINIO_ROOT_PASSWORD` | Required secret for the private snapshot store. Use a unique random password (at least 32 characters recommended). |
| `MINIO_ROOT_USER` | Local snapshot store identity, default `sandboxd`. |
| `PREVIEW_BASE_URL` | Separate preview origin; defaults to `http://localhost:18081` for local access. |
| `PREVIEW_BIND_IP` / `PREVIEW_PORT` | Published preview listener, default `127.0.0.1:18081`. Set a private reachable interface for a remote reverse proxy. |

```sh
docker compose config --quiet
docker compose build minio sandboxd sandboxd-mcp
docker compose up -d --remove-orphans
docker compose exec sandboxd-mcp python check_mcp.py
```

Preserve the existing Compose project name and stored data when migrating. Before upgrading from the older three-volume layout, follow the storage migration instructions below. Do not use `down -v` or delete the old volumes until the new layout has been verified. Both `SANDBOXD_FASTMCP_REF` and `SANDBOXD_REF` default to `main` and can optionally be set to a branch, tag, or commit SHA. The daemon and its Swagger specification are built from the same selected upstream revision. The build converts Swagger 2 to OpenAPI 3 and runs tests before deployment.

To fetch the latest upstream code rather than reuse a cached Git checkout, run:

```sh
docker compose build --no-cache sandboxd sandboxd-mcp
```

A moving branch can introduce breaking API changes. The reviewed tool catalog remains fail-closed, and incompatible schema changes can fail the build. Refresh the tool list in your MCP client after changes.

## Storage configuration

All six persistent storage sources are independently configurable through the project environment. The defaults are named Docker volumes. Set any source variable to an **absolute host directory** to use a real bind mount instead. Named volumes not used by the resolved Compose project are pruned from its configuration, so no new named volume is required for a bind. Previously created volumes are not automatically deleted. You can mix the two modes; for named volumes, use the default names declared below.

| Source variable | Default named volume | Default container path | Contents |
|---|---|---|---|
| `SANDBOXD_DATA_MOUNT` | `sandboxd-data` | `/var/lib/sandboxd` | Engine state and disposable sandbox disks under `sandboxes/` |
| `SANDBOXD_IMAGES_MOUNT` | `sandboxd-images` | `/var/lib/sandboxd/images` | Imported and locally materialized base images |
| `SANDBOXD_SNAPSHOT_TMP_MOUNT` | `sandboxd-snapshot-tmp` | `/var/lib/sandboxd/snapshot-tmp` | Temporary snapshot and restore archives |
| `SANDBOXD_SNAPSHOT_SETTINGS_MOUNT` | `sandboxd-snapshot-settings` | `/var/lib/sandboxd/cloud-storage` | Encrypted cloud-storage settings and the encryption key |
| `OAUTH_DATA_MOUNT` | `oauth-data` | `/data` | OAuth signing keys, client registrations and authentication state |
| `MINIO_DATA_MOUNT` | `minio-data` | `/data` | Snapshot archives, manifests and promoted-image references only |

The daemon mount targets are also configurable through `SANDBOX_STATE_DIR`, `SANDBOX_IMAGES_DIR`, `SNAPSHOT_TEMP_DIR` and `SNAPSHOT_SETTINGS_DIR`. Compose uses the same resolved paths for the mount targets and the daemon environment. When the last three destination variables are unset, they are derived from the state directory. OAuth and MinIO retain their internal `/data` paths. FastMCP has no persistent mount; its temporary files are stored in tmpfs.

Example with all six sources bound to separate directories on the Docker host:

```dotenv
SANDBOXD_DATA_MOUNT=/srv/sandboxd/state
SANDBOXD_IMAGES_MOUNT=/srv/sandboxd/images
SANDBOXD_SNAPSHOT_TMP_MOUNT=/srv/sandboxd/snapshot-tmp
SANDBOXD_SNAPSHOT_SETTINGS_MOUNT=/srv/sandboxd/cloud-storage
OAUTH_DATA_MOUNT=/srv/sandboxd/oauth
MINIO_DATA_MOUNT=/srv/sandboxd/minio
```

Pre-create the host directories and use local filesystems compatible with the sandbox engine, such as ext4, XFS or btrfs. Do not reuse or overlap host mount sources. Preserve numeric ownership, modes and filesystem metadata. Base image files have UID-shifted ownership; never recursively chown them. The MinIO container runs as UID/GID 10001:10001, so a fresh MinIO bind directory must be writable by that identity. Preserve the existing OAuth directory ownership or use the gateway image's runtime identity for a fresh directory. Protect snapshot settings, OAuth data and MinIO data from unauthorized host access.

### Migrating existing data

Before deploying the six-mount layout, finish active snapshot operations and export or snapshot any work that needs to survive. Running sandboxes are disposable and cannot resume after a daemon restart. Stop the old stack without deleting its volumes. Copy data from the old volumes to the selected new locations, preserving numeric ownership, modes, hardlinks, symlinks, sparse files, extended attributes and ACLs (for example, using host-side `rsync -aHAXS --numeric-ids` as root). The following table assumes the previous default container layout:

| Previous source | New storage |
|---|---|
| `sandboxd-data/` excluding `images/`, `snapshot-tmp/` and `cloud-storage/` | `SANDBOXD_DATA_MOUNT` |
| `sandboxd-data/images/` | `SANDBOXD_IMAGES_MOUNT` |
| `sandboxd-data/snapshot-tmp/` | `SANDBOXD_SNAPSHOT_TMP_MOUNT` (normally empty after all jobs finish) |
| `sandboxd-data/cloud-storage/` | `SANDBOXD_SNAPSHOT_SETTINGS_MOUNT` |
| `oauth-data/` | `OAUTH_DATA_MOUNT` |
| `minio-data/` | `MINIO_DATA_MOUNT` |

Use the actual source paths reported by `docker inspect` on the old containers before they are recreated. For an upgrade that keeps the old `sandboxd-data` volume, copy its three nested directories to their new mounts first; the new mounts hide the old directories. Do not copy into the same source directory. Keep the original project name, credentials, S3 bucket and prefix unless intentionally migrating them. Do not remove the old data until the images, snapshots and OAuth connection are confirmed working. If only the local image store is lost but MinIO is intact, a promoted image can be materialized again from its saved snapshot. Locally imported images that were never backed up must be reimported.

## Image and snapshot persistence (MinIO)

MinIO is dedicated to preserving reusable sandbox environments. It stores compressed filesystem snapshots, their manifests, and references that allow promoted base images to be materialized again when needed. A snapshot can also be restored directly without promoting it to a base image.

MinIO is **not** the storage backend for running sandboxes. The sandbox engine keeps its writable layers in local storage (`SANDBOXD_DATA_MOUNT`) and its materialized base images in `SANDBOXD_IMAGES_MOUNT`. Normal file operations, command execution, and creation from an already-local base image do not require S3 transfers. MinIO is involved when saving or restoring snapshots, promoting images, or fetching a missing promoted image. It does not store running processes, RAM, OAuth state, or ordinary MCP file transfers.

The stack builds the original MinIO Community server and client from official archived release binaries, verifying SHA-256 checksums for amd64 and arm64. The project is no longer maintained; the bundled server is a historical release, not a supported or security-updated distribution. Keep it private, and consider a maintained S3 implementation if your security requirements change. MinIO runs without published host ports or a public console. The daemon and the store share the isolated `snapshots` Docker network. `MINIO_DATA_MOUNT` selects persistent MinIO storage, independent of the daemon and OAuth storage.

On first start, the container waits for MinIO, creates the configured bucket idempotently, and becomes healthy only after the bucket is available. The sandboxd service waits for this health check. The daemon defaults to `SNAPSHOT_ENABLED=true`, path-style S3 access at `http://minio:9000`, and one concurrent snapshot operation. Use the same Compose project name and preserve all volumes across upgrades. A saved or disconnected cloud-storage configuration in sandboxd takes precedence over environment settings; consult upstream documentation if snapshots remain disabled.

The default snapshot retention is not a disk quota. Manual snapshots and promoted images can accumulate. Monitor free space, limit automatic snapshot retention via `sandbox_snapshot_policy` (for example, retain three), and remove obsolete backups using the upstream administrative interface. Do not apply a blanket S3 expiration policy that can delete manifests or archives still referenced by promoted images. Snapshots store files, not live processes or RAM.

## Application previews

Previews are enabled by default, using the daemon's separate port 8081, published on `127.0.0.1:18081`. The default preview origin is `http://localhost:18081`. For remote use, configure a dedicated DNS domain such as `https://preview.example.com` via `PREVIEW_BASE_URL`. Set `PREVIEW_BIND_IP` to an interface reachable by your reverse proxy and configure wildcard DNS, a wildcard TLS certificate, and an HTTPS reverse proxy for `*.preview.example.com` to that host's preview port. Preserve the original Host header and allow WebSocket upgrades. Do not route previews through the OAuth gateway or share its hostname. Capability URLs grant access to anyone holding them until revoked or expired. Do not expose the daemon's REST port.

Start an HTTP service inside the sandbox, inspect `sandbox_ports`, call `sandbox_preview` with the listening port, and revoke it using the exact 48-character hexadecimal ID returned in the response (or listed by `sandbox_list_previews`). Set `PREVIEW_ENABLED=false` if you do not want previews; leave the listener bound to loopback when disabled.

## Environment-controlled tool whitelist

```dotenv
MCP_TOOL_WHITELIST=all
MCP_TOOL_BLACKLIST=
```

`all` means the 43 reviewed tools, never the entire daemon API. `none` or an empty value disables all tools. Use comma-separated names to select a subset. The blacklist is applied last. Unknown names cause startup to fail. For example:

```dotenv
MCP_TOOL_WHITELIST=all
MCP_TOOL_BLACKLIST=sandbox_preview,sandbox_snapshot_policy
```

Alternatively, set `MCP_TOOL_WHITELIST=sandbox_create,sandbox_exec,sandbox_upload_file,sandbox_download_file`. The selection applies to both automatically generated and dedicated tools. After changing the project environment, run `docker compose up -d --force-recreate sandboxd-mcp` (no rebuild required), then refresh the ChatGPT connector. Internal REST operations required by an enabled dedicated tool remain allowed even when they are not published as standalone tools. The whitelist controls the MCP interface; it does not restrict shell commands within a sandbox or isolate users of the same daemon from one another.

## Tool catalog

### OpenAPI-generated tools (28)

- Lifecycle: `sandbox_create`, `sandbox_list`, `sandbox_inspect`, `sandbox_destroy`, `sandbox_keepalive`.
- Monitoring: `sandbox_capacity`, `sandbox_stats`, `sandbox_changes`.
- Execution: `sandbox_exec`.
- Files: `sandbox_list_files`, `sandbox_stat_file`, `sandbox_mkdir`, `sandbox_delete_file`.
- Sessions: `sandbox_session_list`, `sandbox_session_create`, `sandbox_session_exec`, `sandbox_session_destroy`.
- Snapshots: `sandbox_snapshot`, `sandbox_snapshot_policy`, `sandbox_list_snapshots`, `sandbox_inspect_snapshot`, `sandbox_snapshot_progress`.
- Images: `sandbox_list_images`, `sandbox_promote_image`.
- Networking and previews: `sandbox_ports`, `sandbox_preview`, `sandbox_list_previews`, `sandbox_revoke_preview`.

### Dedicated tools (15)

| Tool | Purpose |
|---|---|
| `sandbox_upload_file` | Import a ChatGPT attachment into a sandbox |
| `sandbox_download_file` | Return a binary file as an embedded MCP resource |
| `sandbox_read_file` | Read UTF-8 text up to 256 KiB |
| `sandbox_write_file` | Write text files |
| `sandbox_restore` | Restore a snapshot (convenience wrapper for sandbox_create) |
| `sandbox_start_service` | Start a persistent process in a dedicated session |
| `sandbox_view_image` | Return PNG/JPEG/GIF/WebP as ImageContent |
| `sandbox_upload_archive` | Import a ZIP into a new directory, rejecting links and path traversal |
| `sandbox_download_directory` | Export a directory as a ZIP containing regular files, excluding links |
| `sandbox_exec_async` | Launch an asynchronous command in a dedicated session |
| `sandbox_job_status` | Retrieve job state and exit code and clean up completed sessions |
| `sandbox_job_logs` | Read incremental logs using byte offsets |
| `sandbox_job_cancel` | Close a job's session while preserving logs |
| `sandbox_apply_patch` | Validate or apply a unified diff inside the sandbox |
| `sandbox_search_files` | Perform bounded literal or regular-expression searches inside the sandbox |

There is no `sandbox_screenshot` tool. Global administrative operations (S3 credentials, image and snapshot deletion), SSE execution, and WebSocket terminals are not exposed. `sandbox_create` respects daemon defaults, including TTL. OpenAPI-generated tool parameters are not necessarily identical to those of the original Go MCP server.

## File limits and security

The file and archive limits are positive integers controlled by the project environment; the adapter does not impose an additional fixed 32 MiB ceiling. The example permits 100 MiB uploads and downloads:

| Variable | Example | Purpose |
|---|---:|---|
| `SANDBOX_FILE_MAX_BYTES` | 104857600 | Daemon-side upload limit |
| `FILE_UPLOAD_MAX_BYTES` | 104857600 | MCP attachment and text upload limit |
| `FILE_DOWNLOAD_MAX_BYTES` | 104857600 | MCP binary file and ZIP export limit |
| `FILE_ARCHIVE_MAX_EXPANDED_BYTES` | 67108864 | Total uncompressed ZIP size and per-member bound |
| `FILE_ARCHIVE_MAX_ENTRIES` | 2048 | Maximum number of archive entries |
| `FILE_IMAGE_MAX_BYTES` | 4194304 | Image result limit, also bounded by the download limit |
| `FILE_INGRESS_ALLOWED_HOSTS` | files.oaiusercontent.com | Allowed HTTPS attachment hosts; the code also recognizes the OpenAI Azure storage hostname pattern |

Large values are not a guarantee that the client, daemon, gateway, proxy, sandbox storage, or network can handle them. Embedded binary exports use base64, which increases the wire payload by about one third. File and archive data are processed in memory, and serialization and concurrent requests can consume additional memory. Size the `MCP_MEMORY_LIMIT` accordingly. The text-reading tool has a separate 256 KiB context-oriented limit.

Uploads use `openai/fileParams`, HTTPS, a host allowlist, validation of every redirect, DNS pinning to public IP addresses, and the configured size limits. Downloads return embedded binary resources, not public URLs. The `.invalid` identifier is not a download URL. File and image rendering or materialization by ChatGPT must be tested with the actual client. ZIP archives are validated before the destination directory is created, but a write failure may leave partial contents. ZIP exports skip symbolic links and special files; pause writers for a consistent export. Archives are never extracted onto the host filesystem.

## Jobs, previews, and snapshots

Jobs and services use sandboxd's persistent shells. Do not daemonize job commands or append `&`; poll status until completion to free the session slot. Metadata and logs are stored inside the sandbox and survive MCP restarts, but not sandbox destruction or expiry. Jobs do not automatically extend the TTL or idle timeout. Cancellation terminates the session's process group, not processes that deliberately detach from it. The corresponding operations require `patch`, `grep`, `head`, `cut`, `tail`, and `base64` in the sandbox image. Patch application is not transactional.

The OAuth gateway is the only external MCP endpoint. Internal communication requires bearer authentication; only the privileged daemon manages namespaces. The original sandboxd previews, if configured, may use capability URLs without OAuth: never use them to transfer attachments. Disable `sandbox_preview` if you do not want this exposure. Snapshots use the bundled private S3-compatible store by default; `sandbox_snapshot` stops the sandbox by default unless `keep_running=true`.

## Validation

`python -m unittest -v test_transfer test_whitelist test_extras test_mcp` runs during the build. The integration tests use the converted specification and FastMCP with a simulated REST backend; they do not replace tests against the real daemon or ChatGPT. `check_mcp.py` verifies bearer authentication, the exact set of enabled tools, and read-only daemon operations.
