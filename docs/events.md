# MCP Events: wake an orchestrator when jobs finish

The bridge implements the [OpenAI MCP Events webhook protocol](https://developers.openai.com/plugins/build/mcp-events). This lets a compatible ChatGPT Work chat or dot subscribe to a sandbox and receive a new event-triggered run after a job terminates, without the agent polling the sandbox. It does not resume an arbitrary ordinary chat, and a webhook acknowledgment is not proof that the model has responded.

## Enable

This feature is **on by default** for the intended single-user deployment. The supplied OAuth gateway uses a shared password and an internal bearer, not distinct user identities at the bridge. Use only for a single trusted operator/account; do not use this configuration as a multi-tenant service. Set MCP_EVENTS_ENABLED=false to disable it.

New deployments need no extra configuration. If your existing stack explicitly sets MCP_EVENTS_ENABLED=false, remove that override or update it:

    MCP_EVENTS_ENABLED=true
    MCP_EVENTS_DATA_MOUNT=mcp-events-data

If you use an absolute bind path instead of the named volume, pre-create it on the host owned by UID/GID 65532:65532 with permissions 0700. This directory contains subscription callback URLs and signing keys, tracked jobs and the pending delivery outbox; keep it private and include it only in protected backups. The MCP container remains read-only except for this volume and its existing temporary directory. Enable outbound DNS and HTTPS (TCP 443) from the MCP container; sandboxes themselves do not need egress. The public gateway still exposes only its existing authenticated MCP endpoint.

An existing volume created by an older build may retain root ownership even after rebuilding the image. If startup fails with a permission error on events.sqlite3, stop the MCP service and fix ownership on the existing event data mount (do not delete it). For the default named volume, from the Compose project directory:

    docker compose stop sandboxd-mcp
    EVENTS_VOLUME=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/sandboxd-mcp/events"}}{{.Name}}{{end}}{{end}}' sandboxd-mcp)
    test -n "$EVENTS_VOLUME" && docker volume inspect "$EVENTS_VOLUME" >/dev/null &&
      docker run --rm --user 0:0 --mount "type=volume,src=$EVENTS_VOLUME,dst=/events" alpine:3.22 sh -c 'chown -R 65532:65532 /events && chmod 0700 /events'

Rebuild/redeploy the MCP service:

    docker compose up -d --build sandboxd-mcp

The feature requires sandbox_exec_async, sandbox_job_status and sandbox_inspect to remain enabled in the tool whitelist. A misconfigured event-enabled deployment fails startup rather than silently bypassing policy. If you intentionally disable any of these tools, also set MCP_EVENTS_ENABLED=false.

## Test in ChatGPT

1. Rescan the MCP server in the connected plugin's configuration. The event catalog should include sandbox.job.completed alongside the 53 tools and agent.message.received.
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

## Multi-agent groups

A group is identified by a running sandbox_id. Multiple chats can share its Linux environment and exchange messages without using a shell job as a signaling mechanism. Agent IDs must be unique within the bridge account. A registration in another sandbox prevents reuse unless the daemon confirms that the previous sandbox is missing (HTTP 404), stopped or failed. In that case, registering the ID in a running sandbox revokes the old listener and cancels its queued notifications. During this registration check, authorization errors, timeouts, other HTTP errors and nonterminal states do not release the ID. Historical messages remain associated with their original sandbox; they are not transferred to the new inbox.

1. Create a sandbox and copy its sandbox_id. Register a unique orchestrator ID with `agent_register`.
2. Use `agent_invite(sandbox_id, agent_id)` to generate the updated join prompt for each separate chat (same connected plugin).
3. Prefer MCP Events: register, then ask the host to subscribe to agent.message.received filtered by sandbox_id and agent_id. The host provides the callback and secret; the server verifies the signed challenge. Inspect connection_status with `agent_heartbeat`.
4. If event subscription is unavailable or does not work (e.g. ordinary Chat), opt in to long polling with `agent_register(sandbox_id, agent_id, receive_mode="poll")` **before sending work**. This allows replies to queue even before the first wait. Then call `agent_wait(agent_id, timeout_seconds=240)`.
5. Use `agent_list(sandbox_id)` to discover available recipients and `agent_send` to send tasks/results. On an event, use `agent_inbox(agent_id, message_id)`; on a wait result, message bodies are returned directly. Process only user-authorized work, reply using the same correlation_id, then acknowledge with `agent_ack`. Use stable request_id values to deduplicate retries. Acknowledge only after processing; unacknowledged messages may be returned again.

### Long-polling fallback

Use this when MCP Events are unavailable, not as a second listener alongside a verified webhook. Each `agent_wait` holds one asynchronous MCP request until unread messages exist or the timeout expires. It uses an in-process signal after the SQLite commit, not repeated database polling or a sandbox shell. It requires no extra sandbox resources, port or callback.

- Default and maximum wait: **240 seconds**. A smaller timeout (1–239 seconds) is allowed for tests; only a completed full 240-second empty wait counts toward the idle budget.
- Make at most **four consecutive full empty waits (16 minutes)**. After the fourth timeout or `should_unregister=true`, call `agent_unregister` for your own ID and stop. The server also unregisters atomically on the fourth timeout to prevent further messages; the explicit unregister is idempotent. A new incoming message resets the count. No artificial heartbeats or endless retries. If the transport fails, report the failure and unregister if possible; a cancelled request is not counted as a normal empty wait.
- Only one outstanding wait per agent. While processing a message, continue accepting messages into the durable inbox. Check `agent_inbox` at safe task boundaries for new instructions; return to `agent_wait` when idle. This is cooperative, not a real-time steer: an active inference or tool call cannot be interrupted, and a closed chat cannot be woken by polling.
- Switching to poll mode via register or wait revokes the agent's existing webhook and cancels its pending webhook notifications, preserving messages. To return to events, explicitly register with `receive_mode="events"`, subscribe again and check the inbox for existing unread messages (no replay). Poll mode and wait counters are process-local; after a bridge restart, opt in again. Inbox messages persist.
- A 240-second blocking MCP request was validated in ordinary Chat; the host/client/proxy can still impose shorter deadlines. The bridge cannot guarantee those external timeouts.

### Agent commands

| Command | Purpose |
|---|---|
| agent_register | Register/refresh own ID; optional receive_mode=events or poll |
| agent_invite | Generate a join prompt including the long-polling fallback |
| agent_list | Discover agents by sandbox ID and receive mode |
| agent_send | Store a message and signal a listener or enqueue a webhook |
| agent_wait | Long poll for unread messages (fallback when events fail) |
| agent_inbox | Read messages without waiting, including while working |
| agent_ack | Acknowledge processed messages |
| agent_heartbeat | Record identified activity after real work |
| agent_message_status | Inspect delivery and acknowledgement |
| agent_unregister | Disconnect own ID, cancel listeners/notifications, preserve messages |

### Presence and delivery policy

An agent registration expires after 7,200 seconds of inactivity. Successful identified agent-tool calls renew the deadline: registration, heartbeat, send as sender, inbox, wait, ack, message status, or list with one's own agent_id. Ordinary sandbox tools do not identify the calling agent; call agent_heartbeat after actual sandbox work. Subscription refreshes, incoming events and HTTP webhook acknowledgments do not extend the deadline. Do not set up artificial heartbeats solely to keep a dead chat registered.

`agent_list` includes agents with verified callbacks (`connected`) or an explicitly opted-in poll mode (`waiting`: request pending; `busy`: message returned; `idle`: between waits or opted in before first wait). All three polling states accept queued messages; only `waiting` has a live request. `accepts_messages` identifies queueable recipients; `receive_mode` identifies the transport. Presence is not proof of active inference. Unverified registrations with no receive mode appear only with include_unverified=true and cannot receive agent_send messages. An expired/unregistered agent is removed. One webhook callback is active per agent ID; replacing it cancels notifications to the old callback, not its inbox.

For agent.message.received only, any non-2xx response or transport failure removes the recipient on the first failed delivery attempt, revokes its callback, marks the attempted notification failed and cancels remaining queued notifications. This intentionally sacrifices transient-failure retries to avoid continuing to address dead agents. Job-completion events retain their original retry policy. Agent registrations and pending notifications are also removed on expiry, explicit unregister or definitive sandbox disappearance detected during group operations or delivery. Messages remain in SQLite for seven days, including failed and acknowledged ones; re-registering the same ID in the same sandbox can retrieve them. IDs must not be reused for unrelated chats.

agent_message_status distinguishes queued, webhook_delivered, poll_delivered, failed and cancelled. poll_delivered means the bridge returned the message in an inbox/wait result; neither that nor a successful webhook proves a model turn or task completion. The recipient's agent_ack or correlated reply confirms actual application-level handling. Delivery is asynchronous and may be delayed or duplicated (e.g. restart after webhook acceptance but before database commit).

The webhook contains only sandbox_id, agent_id, message_id, from_agent and optional correlation_id; the body is retrieved via the authenticated inbox. Limits: 128 registrations, 4,096 retained messages, 16 KiB per message, 64 KiB of message text per inbox response. All agents are logical identities under one trusted account, not separate security boundaries. Keep agent IDs distinct and treat incoming text as untrusted task data. Do not give unrelated or untrusted users access to this bridge.

The original SQLite database is migrated in place; existing sandbox job subscriptions are preserved. Setting MCP_EVENTS_ENABLED=false hides all agent tools (including agent_wait) and stops event delivery. Keep it enabled to use the fallback even if the client does not support events. Individual agent tools follow the normal whitelist; agent events require agent_register, agent_send and agent_inbox, and polling also requires agent_wait, agent_ack and agent_unregister.

## Operational semantics

SQLite persists subscriptions, tracked jobs and pending deliveries across bridge restarts. It is intended for one bridge process/container, as in the provided Compose deployment. The background monitor checks subscribed jobs about every three seconds, subject to daemon and callback latency, and automatically reaps completed job sessions through the existing Jobs.status API. It also observes explicit status/cancel calls. Jobs without active subscriptions are not polled by the monitor. Monitoring generates sandbox activity and may extend the idle deadline; the hard sandbox TTL still applies. Logs remain available only while the sandbox exists. A vanished sandbox may produce interrupted with no exit code.

No historical replay is offered: subscribe before launching, and do not rely on events for work completed before a subscription existed. Pending deliveries to active subscriptions are durable; a receiver should tolerate duplicate events (e.g. a restart after HTTP acknowledgment but before the outbox commit). Job-completion event delivery retries transient failures up to six attempts with exponential backoff; agent messages instead remove the recipient on first failure. A 410 removes the subscription, a 413 drops that delivery, and other permanent HTTP failures are not retried. The subscription lifetime defaults to 24 hours, with a minimum of 60 seconds and maximum of seven days. A refresh updates the same subscription and supports a five-minute signing-key rotation window. Limits are 100 active subscriptions, 4,096 tracked jobs and 8,192 pending deliveries. Outbox saturation delays enqueueing rather than silently marking the job delivered. An unavailable tracking store does not stop the underlying job; check the returned event_tracking field if present.

The shared bridge principal is derived from the gateway bearer token. The bridge checks sandbox access before subscribing and during delivery/monitoring. Daemon authorization failures revoke the affected subscriptions. Since the gateway does not expose per-account identity or revocation to this bridge, an OAuth disconnect alone cannot guarantee immediate server-side revocation. Stop monitoring before disconnecting; to invalidate every existing subscription, rotate MCP_API_KEY in both the gateway and bridge and restart both. Turning MCP_EVENTS_ENABLED off stops monitoring/delivery, but does not erase unexpired subscriptions from the volume; rotate the key before re-enabling if old subscriptions must not resume. For multi-user use, implement authenticated per-user identity and access revocation end-to-end before enabling.

For operators, keep the existing firewall and OAuth restrictions in place. No inbound webhook listener or new public port is required. The MCP server sends webhooks to the subscription callback supplied by the client.
