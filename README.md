# sandboxd-fastmcp

An alternative MCP server for [sandboxd](https://github.com/bpradana/sandboxd), with 28 tools generated from OpenAPI and 15 dedicated Python tools, for a total of 43. The sandboxd daemon remains unmodified and isolated. FastMCP replaces the original Go MCP server, Supergateway, and the aggregator. No Docker socket, sandbox volume sharing, or public file endpoints are required.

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
                                  |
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
- App previews, if enabled, use separate capability URLs. Never use them to bypass authenticated file transfer.

## Deployment

The standalone `Dockerfile` contains the `daemon` and `mcp` build targets for a local checkout. The example `docker-compose.yml` is self-contained: its inline Dockerfile clones both source repositories inside the build, using a local build context. This avoids requiring Git support in the Docker builder itself and does not require local source files. Copy the Compose file and configure the variables in [`env.additions`](env.additions) in your stack manager or shell. A physical `.env` file is **not required**; Compose may also read a local `.env` when present. Unset optional daemon variables retain the upstream defaults. The build containers must be able to reach GitHub. The example clones public repositories; private forks require a separate secure build-time authentication setup. Never include tokens in the URL or build configuration.

Set the required values:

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

```sh
docker compose config --quiet
docker compose build sandboxd sandboxd-mcp
docker compose up -d --remove-orphans
docker compose exec sandboxd-mcp python check_mcp.py
```

Preserve the existing Compose project name and named volumes when migrating. Do not use `down -v`, which removes those volumes. Both `SANDBOXD_FASTMCP_REF` and `SANDBOXD_REF` default to `main` and can optionally be set to a branch, tag, or commit SHA. The daemon and its Swagger specification are built from the same selected upstream revision. The build converts Swagger 2 to OpenAPI 3 and runs tests before deployment.

To fetch the latest upstream code rather than reuse a cached Git checkout, run:

```sh
docker compose build --no-cache sandboxd sandboxd-mcp
```

A moving branch can introduce breaking API changes. The reviewed tool catalog remains fail-closed, and incompatible schema changes can fail the build. Refresh the tool list in your MCP client after changes.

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

The OAuth gateway is the only external MCP endpoint. Internal communication requires bearer authentication; only the privileged daemon manages namespaces. The original sandboxd previews, if configured, may use capability URLs without OAuth: never use them to transfer attachments. Disable `sandbox_preview` if you do not want this exposure. Snapshots require separately configured S3-compatible storage; `sandbox_snapshot` stops the sandbox by default unless `keep_running=true`.

## Validation

`python -m unittest -v test_transfer test_whitelist test_extras test_mcp` runs during the build. The integration tests use the converted specification and FastMCP with a simulated REST backend; they do not replace tests against the real daemon or ChatGPT. `check_mcp.py` verifies bearer authentication, the exact set of enabled tools, and read-only daemon operations.
