# MCP Events: wake an orchestrator when jobs finish

The bridge can optionally implement the [OpenAI MCP Events webhook protocol](https://developers.openai.com/plugins/build/mcp-events). This lets a compatible ChatGPT Work chat or dot subscribe to a sandbox and receive a new event-triggered run after a job terminates, without the agent polling the sandbox. It does not resume an arbitrary ordinary chat, and a webhook acknowledgment is not proof that the model has responded.

## Enable

This feature is **off by default**. The supplied OAuth gateway uses a shared password and an internal bearer, not distinct user identities at the bridge. Enable only for a single trusted operator/account. Do not use this configuration as a multi-tenant service.

Set the following in your stack environment:

    MCP_EVENTS_ENABLED=true
    MCP_EVENTS_DATA_MOUNT=mcp-events-data

If you use an absolute bind path instead of the named volume, pre-create it on the host owned by UID/GID 65532:65532 with permissions 0700. This directory contains subscription callback URLs and signing keys, tracked jobs and the pending delivery outbox; keep it private and include it only in protected backups. The MCP container remains read-only except for this volume and its existing temporary directory. Enable outbound DNS and HTTPS (TCP 443) from the MCP container; sandboxes themselves do not need egress. The public gateway still exposes only its existing authenticated MCP endpoint.

Rebuild/redeploy the MCP service:

    docker compose up -d --build sandboxd-mcp

The feature requires sandbox_exec_async, sandbox_job_status and sandbox_inspect to remain enabled in the tool whitelist. A misconfigured event-enabled deployment fails startup rather than silently bypassing policy.

## Test in ChatGPT

1. Rescan the MCP server in the connected plugin's configuration. The event catalog should include sandbox.job.completed alongside the existing 43 tools.
2. Use a ChatGPT Work chat (web, or desktop with Cloud selected) or a dot with event-triggered tasks enabled. Ordinary chat mode is not documented as supporting this mechanism.
3. Create a small Alpine sandbox with a suitable TTL and no external network.
4. Ask ChatGPT to monitor sandbox.job.completed filtered by that sandbox_id and report the terminal state and job ID. Ensure the subscription is active **before** launching work.
5. Launch an asynchronous job (for example, sleep 10; echo worker-finished) using sandbox_exec_async. Do not poll from ChatGPT. When the event triggers a new run, use sandbox_job_logs to retrieve output.
6. Stop monitoring from ChatGPT and destroy the test sandbox after reading its result.

The deployed OAuth gateway and any reverse proxy must forward events/list, events/subscribe and events/unsubscribe JSON-RPC calls on the same authenticated MCP endpoint. Rescan and verify these calls end-to-end after deploying. The bridge tests exercise the FastMCP HTTP endpoint and middleware, not the live OAuth gateway or a real ChatGPT callback.

## Event contract

- Name: sandbox.job.completed
- Required filter: sandbox_id
- Optional filter: job_id (a known tracked job); for short-lived jobs, subscribe by sandbox_id first to avoid missing completion.
- Delivery: webhook, no historical replay (cursor is null).
- Payload: sandbox_id, job_id, state (succeeded, failed, cancelled or interrupted), exit_code when known. It never includes commands, stdout/stderr, credentials or agent instructions.
- Events are generated for jobs submitted through sandbox_exec_async while the feature is enabled. Direct shell/service executions and old jobs are not tracked.
- The timestamp records when the bridge first observes the terminal state, not a precise process exit timestamp.

The server supplies its event capability in initialize (Streamable HTTP, unchanged stateless transport). It handles the three extension RPC methods at the same bearer-protected endpoint. Callbacks use HTTPS on port 443, signed challenge verification, Standard Webhooks HMAC-SHA256, fresh signing timestamps and stable event IDs across retries. DNS is resolved and validated on each connection, TLS is verified against the original hostname, and redirects and nonpublic addresses are refused. Signing secrets are never passed to sandboxes.

## Operational semantics

SQLite persists subscriptions, tracked jobs and pending deliveries across bridge restarts. It is intended for one bridge process/container, as in the provided Compose deployment. The background monitor checks subscribed jobs about every three seconds, subject to daemon and callback latency, and automatically reaps completed job sessions through the existing Jobs.status API. It also observes explicit status/cancel calls. Jobs without active subscriptions are not polled by the monitor. Monitoring generates sandbox activity and may extend the idle deadline; the hard sandbox TTL still applies. Logs remain available only while the sandbox exists. A vanished sandbox may produce interrupted with no exit code.

No historical replay is offered: subscribe before launching, and do not rely on events for work completed before a subscription existed. Pending deliveries to active subscriptions are durable; a receiver should tolerate duplicate events (e.g. a restart after HTTP acknowledgment but before the outbox commit). Event delivery retries transient failures up to six attempts with exponential backoff. A 410 removes the subscription, a 413 drops that delivery, and other permanent HTTP failures are not retried. The subscription lifetime defaults to 24 hours, with a minimum of 60 seconds and maximum of seven days. A refresh updates the same subscription and supports a five-minute signing-key rotation window. Limits are 100 active subscriptions, 4,096 tracked jobs and 8,192 pending deliveries. Outbox saturation delays enqueueing rather than silently marking the job delivered. An unavailable tracking store does not stop the underlying job; check the returned event_tracking field if present.

The shared bridge principal is derived from the gateway bearer token. The bridge checks sandbox access before subscribing and during delivery/monitoring. Daemon authorization failures revoke the affected subscriptions. Since the gateway does not expose per-account identity or revocation to this bridge, an OAuth disconnect alone cannot guarantee immediate server-side revocation. Stop monitoring before disconnecting; to invalidate every existing subscription, rotate MCP_API_KEY in both the gateway and bridge and restart both. Turning MCP_EVENTS_ENABLED off stops monitoring/delivery, but does not erase unexpired subscriptions from the volume; rotate the key before re-enabling if old subscriptions must not resume. For multi-user use, implement authenticated per-user identity and access revocation end-to-end before enabling.

For operators, keep the existing firewall and OAuth restrictions in place. No inbound webhook listener or new public port is required. The MCP server sends webhooks to the subscription callback supplied by the client.
