"""Agent registration, verified presence, sandbox routing and failure handling."""
import asyncio
import base64
import json
import hmac
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastmcp import Client
from fastmcp.exceptions import ToolError

from agents import (AGENT_EVENT, AGENT_IDLE_SECONDS, AGENT_TOOLS, AgentError,
                    register_agent_tools)
from events import EVENT, EventError, Events
from server import create_server, create_http_app, read_spec
from test_events import KEY, SECRET, NEW_SECRET, Receiver, params
from whitelist import EXPECTED_TOOLS

SID = 'sbx_test'
OTHER = 'sbx_other'
A = 'orchestrator'
B = 'worker'
C = 'other-worker'


def subscription(agent_id, sandbox_id=SID, url=None, secret=SECRET, **extra):
    return {'name': AGENT_EVENT, 'arguments': {'agent_id': agent_id, 'sandbox_id': sandbox_id},
            'delivery': {'mode': 'webhook', 'url': url or f'https://{agent_id}.example.com/events',
                         'secret': secret}, **extra}


class AgentTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'events.sqlite3'
        self.now = 1800000000
        self.receiver = Receiver()
        self.rest = AsyncMock(return_value={'state': 'running'})
        self.events = self.new_service()

    def new_service(self, owner='gateway-key'):
        service = Events(self.path, owner, clock=lambda: self.now, sender=self.receiver)
        service.bind(AsyncMock(), self.rest)
        return service

    @property
    def agents(self):
        return self.events.agents

    async def asyncTearDown(self):
        await self.events.stop()

    async def connect(self, agent_id, sid=SID):
        self.agents.register(sid, agent_id)
        return await self.events.subscribe(subscription(agent_id, sid))

    def tools(self):
        # Exercise the same asynchronous handlers as the MCP server, while
        # controlling exactly when the daemon's inspection completes.
        handlers = {}

        def tool(**kwargs):
            def register(handler):
                handlers[handler.__name__] = handler
                return handler
            return register

        register_agent_tools(tool, self.agents, self.events.inspect)
        return handlers

    async def test_orphan_recovery_cancels_webhook_and_keeps_history(self):
        await self.connect(A)
        await self.connect(B)
        old = self.agents.get(B)
        mid = self.agents.send(A, B, 'old sandbox only', request_id='req')['message_id']
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 1)

        async def inspect(method, path, **kwargs):
            if path.endswith('/' + SID):
                raise ToolError('sandboxd HTTP 404: missing')
            return {'state': 'running'}

        self.rest.side_effect = inspect
        tools = self.tools()
        result = await tools['agent_register'](OTHER, B, receive_mode='poll')
        self.assertTrue(result['created'])
        self.assertEqual(result['sandbox_id'], OTHER)
        self.assertEqual(result['receive_mode'], 'poll')
        self.assertNotEqual(self.agents.get(B)['generation'], old['generation'])
        self.assertIsNone(self.agents.subscription(B, self.now))
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)
        self.assertEqual(self.agents.message_status(A, mid)['delivery_state'], 'cancelled')
        self.assertEqual(self.agents.inbox(B)['messages'], [])
        self.assertEqual(self.agents.inbox(B, message_id=mid)['messages'], [])
        with self.assertRaises(AgentError):
            self.agents.ack(B, [mid])
        with self.assertRaises(AgentError):
            self.agents.message_status(B, mid)

        self.agents.register(OTHER, C, receive_mode='poll')
        new = self.agents.send(C, B, 'new sandbox', request_id='req')['message_id']
        self.assertEqual((await self.agents.wait(B))['messages'][0]['message_id'], new)
        # Retrying registration refreshes the same generation and listener.
        generation = self.agents.get(B)['generation']
        result = await tools['agent_register'](OTHER, B)
        self.assertFalse(result['created'])
        self.assertEqual(result['receive_mode'], 'poll')
        self.assertEqual(self.agents.get(B)['generation'], generation)
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM agent_messages').fetchone()[0], 2)

    async def test_terminal_orphan_recovery_stops_old_waiter(self):
        tools = self.tools()
        for state in ('stopped', 'failed'):
            with self.subTest(state=state):
                self.agents.register(SID, B, receive_mode='poll')
                generation = self.agents.get(B)['generation']
                waiting = asyncio.create_task(self.agents.wait(B))
                await asyncio.sleep(0)
                self.assertEqual(self.agents.heartbeat(B)['connection_status'], 'waiting')

                async def inspect(method, path, **kwargs):
                    return {'state': state if path.endswith('/' + SID) else 'running'}

                self.rest.side_effect = inspect
                result = await tools['agent_register'](OTHER, B, receive_mode='poll')
                self.assertEqual(result['sandbox_id'], OTHER)
                self.assertEqual(result['connection_status'], 'idle')
                self.assertNotEqual(self.agents.get(B)['generation'], generation)
                self.assertEqual((await asyncio.wait_for(waiting, 1))['status'], 'stopped')
                self.assertEqual(self.agents.heartbeat(B)['connection_status'], 'idle')
                self.agents.unregister(B)

    async def test_orphan_recovery_requires_definitive_inspection(self):
        await self.connect(A)
        await self.connect(B)
        old = self.agents.get(B)
        sub = self.agents.subscription(B, self.now)['id']
        mid = self.agents.send(A, B, 'keep queued')['message_id']
        tools = self.tools()
        for outcome in ('running', 'starting', 'stopping', 'unknown', None,
                        ToolError('sandboxd HTTP 401: unauthorized'),
                        ToolError('sandboxd HTTP 403: forbidden'),
                        ToolError('sandboxd HTTP 500: internal error'),
                        ToolError('sandboxd HTTP 502: upstream error'),
                        ToolError('sandboxd REST request failed'), TimeoutError()):
            with self.subTest(outcome=outcome):
                async def inspect(method, path, **kwargs):
                    if path.endswith('/' + SID):
                        if isinstance(outcome, Exception):
                            raise outcome
                        return {'state': outcome}
                    return {'state': 'running'}

                self.rest.side_effect = inspect
                with self.assertRaisesRegex(ToolError, 'already registered in another sandbox'):
                    await tools['agent_register'](OTHER, B, receive_mode='poll')
                self.assertEqual(dict(self.agents.get(B)), dict(old))
                self.assertEqual(self.agents.subscription(B, self.now)['id'], sub)
                self.assertEqual(self.agents.message_status(A, mid)['delivery_state'], 'queued')
                self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 1)

    async def test_orphan_recovery_rechecks_new_sandbox_and_input(self):
        self.agents.register(SID, B, receive_mode='poll')
        self.agents.register(OTHER, C, receive_mode='poll')
        old = self.agents.get(B)
        other = self.agents.get(C)
        tools = self.tools()
        calls = 0

        async def inspect(method, path, **kwargs):
            nonlocal calls
            if path.endswith('/' + SID):
                return {'state': 'stopped'}
            calls += 1
            if calls == 2:
                raise ToolError('sandboxd HTTP 403: forbidden')
            return {'state': 'running'}

        self.rest.side_effect = inspect
        with self.assertRaisesRegex(ToolError, 'unavailable or unauthorized'):
            await tools['agent_register'](OTHER, B, receive_mode='poll')
        self.assertEqual(dict(self.agents.get(B)), dict(old))
        self.assertEqual(dict(self.agents.get(C)), dict(other))

        async def inspect(method, path, **kwargs):
            return {'state': 'failed' if path.endswith('/' + SID) else 'running'}

        self.rest.side_effect = inspect
        with self.assertRaisesRegex(ToolError, 'description'):
            await tools['agent_register'](OTHER, B, description='x' * 1025)
        self.assertEqual(dict(self.agents.get(B)), dict(old))
        self.agents.poll_enabled = False
        with self.assertRaisesRegex(ToolError, 'disabled by tool policy'):
            await tools['agent_register'](OTHER, B, receive_mode='poll')
        self.assertEqual(dict(self.agents.get(B)), dict(old))

    async def test_orphan_inspection_cannot_revoke_replaced_registration(self):
        tools = self.tools()
        for new_sid in (SID, OTHER, 'sbx_third'):
            with self.subTest(new_sid=new_sid):
                self.agents.register(SID, B, receive_mode='poll')
                entered, release = asyncio.Event(), asyncio.Event()

                async def inspect(method, path, **kwargs):
                    if path.endswith('/' + SID):
                        entered.set()
                        await release.wait()
                        raise ToolError('sandboxd HTTP 404: missing')
                    return {'state': 'running'}

                self.rest.side_effect = inspect
                attempt = asyncio.create_task(tools['agent_register'](OTHER, B, receive_mode='poll'))
                try:
                    await asyncio.wait_for(entered.wait(), 1)
                    self.agents.unregister(B)
                    self.agents.register(new_sid, B, description='replacement', receive_mode='poll')
                    replacement = dict(self.agents.get(B))
                    release.set()
                    with self.assertRaisesRegex(ToolError, 'Registration changed'):
                        await asyncio.wait_for(attempt, 1)
                    self.assertEqual(dict(self.agents.get(B)), replacement)
                    self.assertTrue(self.agents.heartbeat(B)['accepts_messages'])
                finally:
                    release.set()
                    if not attempt.done():
                        attempt.cancel()
                        await asyncio.gather(attempt, return_exceptions=True)
                    self.agents.unregister(B)

    async def test_send_cannot_cross_sandboxes_after_sender_reclaimed(self):
        self.agents.register(SID, B, receive_mode='poll')
        self.agents.register(OTHER, C, receive_mode='poll')
        entered, release = asyncio.Event(), asyncio.Event()
        old_calls = 0

        async def inspect(method, path, **kwargs):
            nonlocal old_calls
            if path.endswith('/' + SID):
                old_calls += 1
                if old_calls == 1:
                    entered.set()
                    await release.wait()
                    return {'state': 'running'}
                return {'state': 'stopped'}
            return {'state': 'running'}

        self.rest.side_effect = inspect
        tools = self.tools()
        sending = asyncio.create_task(tools['agent_send'](B, C, 'stale send'))
        try:
            await asyncio.wait_for(entered.wait(), 1)
            await tools['agent_register'](OTHER, B, receive_mode='poll')
            release.set()
            with self.assertRaisesRegex(ToolError, 'Registration changed'):
                await asyncio.wait_for(sending, 1)
            self.assertEqual(self.agents.inbox(C)['messages'], [])
            self.assertEqual(self.agents.get(B)['sandbox'], OTHER)
        finally:
            release.set()
            if not sending.done():
                sending.cancel()
                await asyncio.gather(sending, return_exceptions=True)

    async def test_registration_requires_verified_callback(self):
        pending = self.agents.register(SID, A)
        self.assertEqual(pending['connection_status'], 'unverified')
        self.assertEqual(self.agents.list(SID)['agents'], [])
        self.assertEqual(len(self.agents.list(SID, include_unverified=True)['agents']), 1)
        self.receiver.challenge_ok = False
        with self.assertRaises(EventError) as exc:
            await self.events.subscribe(subscription(A))
        self.assertEqual(exc.exception.code, -32015)
        self.assertEqual(self.agents.list(SID)['agents'], [])
        self.receiver.challenge_ok = True
        await self.events.subscribe(subscription(A))
        connected = self.agents.heartbeat(A)
        self.assertEqual(connected['connection_status'], 'connected')
        self.assertIsNotNone(connected['webhook_verified_at'])
        self.assertEqual(self.agents.list(SID)['agents'][0]['agent_id'], A)

    async def test_message_delivery_and_reply(self):
        await self.connect(A)
        await self.connect(B)
        await self.connect(C, OTHER)
        self.assertEqual({x['agent_id'] for x in self.agents.list(SID)['agents']}, {A, B})
        with self.assertRaises(AgentError):
            self.agents.send(A, C, 'Wrong sandbox')
        with self.assertRaises(EventError):
            await self.events.subscribe(subscription(B, OTHER))
        result = self.agents.send(A, B, 'private task body', 'task-1', 'request-1')
        mid = result['message_id']
        self.assertEqual(result['delivery_state'], 'queued')
        duplicate = self.agents.send(A, B, 'private task body', 'task-1', 'request-1')
        self.assertEqual(duplicate['message_id'], mid)
        self.assertTrue(duplicate['duplicate'])
        with self.assertRaises(AgentError):
            self.agents.send(A, B, 'changed', 'task-1', 'request-1')
        await self.events.step()
        self.assertEqual(len(self.receiver.events), 1)
        url, event, headers, body = self.receiver.events[0]
        self.assertIn(B, url)
        self.assertEqual(event['name'], AGENT_EVENT)
        self.assertEqual(event['data'], {'sandbox_id': SID, 'agent_id': B, 'message_id': mid,
                                         'from_agent': A, 'correlation_id': 'task-1'})
        self.assertNotIn(b'private task body', body)
        signed = hmac.digest(KEY, (headers['webhook-id'] + '.' + headers['webhook-timestamp'] + '.').encode() + body, 'sha256')
        self.assertEqual(headers['webhook-signature'], 'v1,' + base64.b64encode(signed).decode())
        state = self.agents.message_status(A, mid)
        self.assertEqual(state['delivery_state'], 'webhook_delivered')
        self.assertIsNone(state['acknowledged_at'])
        self.assertEqual(self.agents.inbox(B, message_id=mid)['messages'][0]['message'], 'private task body')
        self.assertEqual(self.agents.inbox(C, message_id=mid)['messages'], [])
        reply = self.agents.send(B, A, 'done', 'task-1', 'reply-1')
        self.agents.ack(B, [mid])
        self.agents.ack(B, [mid])  # idempotent
        self.assertEqual(self.agents.inbox(B)['messages'], [])
        self.assertIsNotNone(self.agents.message_status(A, mid)['acknowledged_at'])
        await self.events.step()
        self.assertEqual(self.agents.inbox(A, message_id=reply['message_id'])['messages'][0]['message'], 'done')

    async def test_first_delivery_failure_removes_recipient(self):
        await self.connect(A)
        await self.connect(B)
        first = self.agents.send(A, B, 'one')['message_id']
        second = self.agents.send(A, B, 'two')['message_id']
        self.receiver.status = 503
        await self.events.step()
        self.assertEqual(len(self.receiver.events), 1)
        self.assertEqual(self.agents.message_status(A, first)['delivery_state'], 'failed')
        self.assertEqual(self.agents.message_status(A, second)['delivery_state'], 'cancelled')
        self.assertEqual([a['agent_id'] for a in self.agents.list(SID, include_unverified=True)['agents']], [A])
        self.assertFalse(self.agents.get(B))
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)
        with self.assertRaises(AgentError):
            self.agents.send(A, B, 'three')
        self.receiver.status = 200
        await self.connect(B)
        self.assertEqual(len(self.agents.inbox(B)['messages']), 2)

    async def test_transport_error_cuts_agent(self):
        await self.connect(A)
        await self.connect(B)
        mid = self.agents.send(A, B, 'test')['message_id']
        def broken(*args):
            raise TimeoutError()
        self.events.sender = broken
        await self.events.step()
        self.assertFalse(self.agents.get(B))
        self.assertEqual(self.agents.message_status(A, mid)['delivery_state'], 'failed')

    async def test_two_hour_activity_and_no_automatic_renewal(self):
        await self.connect(A)
        await self.connect(B)
        self.now += AGENT_IDLE_SECONDS - 10
        self.agents.heartbeat(A)
        # An automatic subscription refresh and webhook delivery must not
        # extend the recipient's activity timer.
        await self.events.subscribe(subscription(B))
        mid = self.agents.send(A, B, 'ping')['message_id']
        await self.events.step()
        self.assertEqual(self.agents.message_status(A, mid)['delivery_state'], 'webhook_delivered')
        self.now += 10
        await self.events.step()
        self.assertFalse(self.agents.get(B))
        self.assertTrue(self.agents.get(A))
        with self.assertRaises(AgentError):
            self.agents.heartbeat(B)
        self.agents.register(SID, B)
        self.assertEqual(self.agents.heartbeat(B)['connection_status'], 'unverified')
        self.assertEqual([a['agent_id'] for a in self.agents.list(SID)['agents']], [A])

    async def test_expiry_cancels_pending_and_unregister_is_idempotent(self):
        await self.connect(A)
        await self.connect(B)
        self.now += AGENT_IDLE_SECONDS - 1
        self.agents.heartbeat(A)
        mid = self.agents.send(A, B, 'queued')['message_id']
        self.now += 1
        await self.events.step()
        self.assertEqual(self.receiver.events, [])
        self.assertEqual(self.agents.message_status(A, mid)['delivery_state'], 'cancelled')
        await self.connect(B)
        self.assertTrue(self.agents.unregister(B)['unregistered'])
        self.assertFalse(self.agents.unregister(B)['unregistered'])

    async def test_restart_retains_agents_inbox_outbox(self):
        await self.connect(A)
        await self.connect(B)
        mid = self.agents.send(A, B, 'persist')['message_id']
        await self.events.stop()
        self.events = self.new_service()
        self.assertEqual(len(self.agents.list(SID)['agents']), 2)
        await self.events.step()
        self.assertEqual(self.agents.message_status(A, mid)['delivery_state'], 'webhook_delivered')
        self.assertEqual(self.agents.inbox(B)['messages'][0]['message'], 'persist')

    async def test_replacement_cancels_old_destination_and_unsubscribe(self):
        await self.connect(A)
        await self.connect(B)
        mid = self.agents.send(A, B, 'pending')['message_id']
        replacement = subscription(B, url='https://new.example.com/callback', secret=NEW_SECRET)
        await self.events.subscribe(replacement)
        self.assertEqual(self.agents.message_status(A, mid)['delivery_state'], 'cancelled')
        new_mid = self.agents.send(A, B, 'new')['message_id']
        await self.events.step()
        self.assertEqual(self.receiver.events[-1][0], replacement['delivery']['url'])
        self.assertEqual(self.agents.message_status(A, new_mid)['delivery_state'], 'webhook_delivered')
        await self.events.dispatch('events/unsubscribe', replacement)
        self.assertEqual(self.agents.heartbeat(B)['connection_status'], 'unverified')
        with self.assertRaises(AgentError):
            self.agents.send(A, B, 'cannot wake')

    async def test_destroyed_sandbox_cuts_group(self):
        await self.connect(A)
        await self.connect(B)
        await self.connect(C, OTHER)
        self.agents.send(A, B, 'queued')
        self.rest.return_value = {'state': 'stopped'}
        await self.events.step()
        self.assertEqual(self.receiver.events, [])
        self.assertFalse(self.agents.get(A))
        self.assertFalse(self.agents.get(B))
        self.assertTrue(self.agents.get(C))

    async def test_poll_wake_busy_queue_and_reply(self):
        for aid in (A, B):
            self.agents.register(SID, aid, receive_mode='poll')
        self.agents.register(OTHER, C, receive_mode='poll')
        waiting = asyncio.create_task(self.agents.wait(B))
        await asyncio.sleep(0)
        listed = {a['agent_id']: a for a in self.agents.list(SID)['agents']}
        self.assertEqual(listed[B]['connection_status'], 'waiting')
        self.assertTrue(listed[A]['accepts_messages'])
        with self.assertRaises(AgentError):
            self.agents.send(C, B, 'wrong sandbox')
        with self.assertRaises(AgentError):
            await self.agents.wait(B, 1)
        first = self.agents.send(A, B, 'work', 'task', 'req')
        self.assertEqual(first['notifications_queued'], 0)
        self.assertTrue(self.agents.send(A, B, 'work', 'task', 'req')['duplicate'])
        msg = await asyncio.wait_for(waiting, 1)
        self.assertEqual(msg['status'], 'messages')
        self.assertEqual(msg['messages'][0]['message_id'], first['message_id'])
        self.assertEqual(self.agents.message_status(A, first['message_id'])['delivery_state'], 'poll_delivered')
        self.assertEqual(self.agents.heartbeat(B)['connection_status'], 'busy')
        second = self.agents.send(A, B, 'more work')
        self.agents.ack(B, [first['message_id']])
        self.assertEqual((await self.agents.wait(B))['messages'][0]['message_id'], second['message_id'])
        reply = self.agents.send(B, A, 'done', 'task')
        self.assertEqual((await self.agents.wait(A))['messages'][0]['message_id'], reply['message_id'])
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)

    async def test_four_empty_full_waits_unregister_and_reset(self):
        self.agents.register(SID, A, receive_mode='poll')
        self.agents.register(SID, B, receive_mode='poll')
        # Scale the full-length budget down in the unit test; actual MCP
        # schema and production default are still 240 seconds.
        with patch('agents.WAIT_SECONDS', 1):
            first = await self.agents.wait(B, 1)
            self.assertEqual(first['consecutive_empty_waits'], 1)
            msg = self.agents.send(A, B, 'reset')
            got = await self.agents.wait(B, 1)
            self.assertEqual(got['consecutive_empty_waits'], 0)
            self.agents.ack(B, [msg['message_id']])
            for count in range(1, 5):
                result = await self.agents.wait(B, 1)
                self.assertEqual(result['status'], 'timeout')
                self.assertEqual(result['consecutive_empty_waits'], count)
                self.assertEqual(result['should_unregister'], count == 4)
                self.assertEqual(bool(self.agents.get(B)), count < 4)
                if count < 4:
                    self.assertEqual(self.agents.heartbeat(B)['connection_status'], 'idle')
            self.assertFalse(self.agents.unregister(B)['unregistered'])
            with self.assertRaises(AgentError):
                self.agents.send(A, B, 'offline')
            self.agents.register(SID, B, receive_mode='poll')
            self.assertIsNotNone(self.agents.inbox(B, message_id=msg['message_id'])['messages'][0]['acknowledged_at'])

    async def test_poll_cancel_probe_and_removal(self):
        self.agents.register(SID, B)
        probe = await self.agents.wait(B, 1)
        self.assertEqual(probe['consecutive_empty_waits'], 0)
        for value in (0, 241, True):
            with self.assertRaises(AgentError):
                await self.agents.wait(B, value)
        waiting = asyncio.create_task(self.agents.wait(B))
        await asyncio.sleep(0)
        waiting.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await waiting
        self.assertIsNone(self.agents.polls[B].waiter)
        self.assertEqual(self.agents.heartbeat(B)['consecutive_empty_waits'], 0)
        waiting = asyncio.create_task(self.agents.wait(B))
        await asyncio.sleep(0)
        self.agents.unregister(B)
        self.assertEqual((await asyncio.wait_for(waiting, 1))['status'], 'stopped')
        self.agents.register(SID, B, receive_mode='poll')
        waiting = asyncio.create_task(self.agents.wait(B))
        await asyncio.sleep(0)
        self.now += AGENT_IDLE_SECONDS
        await self.events.step()
        self.assertEqual((await asyncio.wait_for(waiting, 1))['status'], 'stopped')

    async def test_poll_switch_and_webhook_independence(self):
        await self.connect(A)
        await self.connect(B)
        first = self.agents.send(A, B, 'before switch')
        self.agents.register(SID, B, receive_mode='poll')
        self.assertEqual(self.agents.message_status(A, first['message_id'])['delivery_state'], 'cancelled')
        self.assertIsNone(self.agents.subscription(B, self.now))
        with self.assertRaises(EventError):
            await self.events.subscribe(subscription(B))
        self.assertEqual((await self.agents.wait(B))['messages'][0]['message'], 'before switch')
        self.agents.ack(B, [first['message_id']])
        waiting = asyncio.create_task(self.agents.wait(B))
        await asyncio.sleep(0)
        self.agents.register(SID, B, receive_mode='events')
        self.assertEqual((await asyncio.wait_for(waiting, 1))['status'], 'stopped')
        await self.events.subscribe(subscription(B))
        self.assertEqual(self.agents.heartbeat(B)['connection_status'], 'connected')
        self.agents.send(A, B, 'via webhook')
        await self.events.step()
        self.assertEqual(len(self.receiver.events), 1)

    async def test_poll_restart_requires_new_listener_but_keeps_inbox(self):
        self.agents.register(SID, A, receive_mode='poll')
        self.agents.register(SID, B, receive_mode='poll')
        mid = self.agents.send(A, B, 'persist')['message_id']
        waiting = asyncio.create_task(self.agents.wait(A))
        await asyncio.sleep(0)
        await self.events.stop()
        self.assertEqual((await asyncio.wait_for(waiting, 1))['status'], 'stopped')
        self.events = self.new_service()
        self.assertEqual(self.agents.list(SID)['agents'], [])
        self.assertEqual((await self.agents.wait(B))['messages'][0]['message_id'], mid)

    async def test_poll_policy_and_pending_registration(self):
        self.agents.register(SID, A)
        self.agents.register(SID, B)
        with self.assertRaises(AgentError):
            self.agents.send(A, B, 'not opted in')
        self.agents.poll_enabled = False
        with self.assertRaises(AgentError):
            self.agents.register(SID, B, receive_mode='poll')
        with self.assertRaises(AgentError):
            await self.agents.wait(B)

    async def test_legacy_job_subscription_still_works(self):
        # Original job event continues using its own independent subscription.
        job = 'job_' + '1' * 32
        await self.events.subscribe(params(sid=SID))
        await self.connect(A)
        self.events.track({'sandbox_id': SID, 'job_id': job})
        self.events.observe({'sandbox_id': SID, 'job_id': job, 'state': 'succeeded', 'exit_code': 0})
        await self.events.step()
        self.assertEqual([x[1]['name'] for x in self.receiver.events], [EVENT])


class AgentProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_fastmcp_reclaims_missing_sandbox_id(self):
        with tempfile.TemporaryDirectory() as root:
            service = Events(Path(root) / 'db.sqlite3', 'key', sender=Receiver())
            service.agents.register(SID, B, receive_mode='poll')
            # Reproduce a bridge restart: the durable registration survives,
            # but the old sandbox and process-local polling state do not.
            await service.stop()
            service = Events(Path(root) / 'db.sqlite3', 'key', sender=Receiver())
            self.assertEqual(service.agents.get(B)['sandbox'], SID)
            self.assertIsNone(service.agents.poll_presence(B))
            requests = []

            def respond(req):
                requests.append(req.url.path)
                if req.url.path.endswith('/' + SID):
                    return httpx.Response(404, json={'message': 'missing'})
                return httpx.Response(200, json={'data': {'state': 'running'}})

            async with httpx.AsyncClient(base_url='http://sandboxd:8070',
                    transport=httpx.MockTransport(respond)) as daemon:
                server = create_server(read_spec(), 'http://sandboxd:8070', 'rest-key',
                                       client=daemon, enabled=EXPECTED_TOOLS, events=service)
                async with Client(server) as client:
                    registered = await client.call_tool('agent_register', {
                        'sandbox_id': OTHER, 'agent_id': B, 'receive_mode': 'poll'})
                    self.assertTrue(registered.structured_content['created'])
                    self.assertEqual(registered.structured_content['sandbox_id'], OTHER)
                    self.assertEqual(requests, ['/api/v1/sandboxes/' + OTHER,
                                                '/api/v1/sandboxes/' + SID,
                                                '/api/v1/sandboxes/' + OTHER])
            await service.stop()

    async def test_real_fastmcp_tools(self):
        with tempfile.TemporaryDirectory() as root:
            service = Events(Path(root) / 'db.sqlite3', 'key', sender=Receiver())
            async with httpx.AsyncClient(base_url='http://sandboxd:8070',
                transport=httpx.MockTransport(lambda req: httpx.Response(
                    200, json={'data': {'state': 'running'}}))) as daemon:
                server = create_server(read_spec(), 'http://sandboxd:8070', 'rest-key',
                                       client=daemon, enabled=EXPECTED_TOOLS, events=service)
                async with Client(server) as client:
                    self.assertEqual({t.name for t in await client.list_tools()}, EXPECTED_TOOLS)
                    inv = await client.call_tool('agent_invite', {'sandbox_id': SID, 'agent_id': B})
                    self.assertIn(SID, inv.structured_content['prompt'])
                    self.assertIn('agent.message.received', inv.structured_content['prompt'])
                    for aid in (A, B):
                        reg = await client.call_tool('agent_register', {'sandbox_id': SID, 'agent_id': aid})
                        self.assertEqual(reg.structured_content['connection_status'], 'unverified')
                        await service.subscribe(subscription(aid))
                    sent = await client.call_tool('agent_send', {'from_agent': A, 'to': B, 'message': 'hello'})
                    mid = sent.structured_content['message_id']
                    await service.step()
                    inbox = await client.call_tool('agent_inbox', {'agent_id': B, 'message_id': mid})
                    self.assertEqual(inbox.structured_content['messages'][0]['message'], 'hello')
                    await client.call_tool('agent_ack', {'agent_id': B, 'message_ids': [mid]})
                    status = await client.call_tool('agent_message_status', {'agent_id': A, 'message_id': mid})
                    self.assertIsNotNone(status.structured_content['acknowledged_at'])
                    listed = await client.call_tool('agent_list', {'sandbox_id': SID, 'agent_id': A})
                    self.assertEqual(len(listed.structured_content['agents']), 2)
                    await client.call_tool('agent_unregister', {'agent_id': B})


    async def test_stateless_http_long_poll_from_two_clients(self):
        with tempfile.TemporaryDirectory() as root:
            service = Events(Path(root) / 'db.sqlite3', 'key', sender=Receiver())
            async with httpx.AsyncClient(base_url='http://sandboxd:8070',
                transport=httpx.MockTransport(lambda req: httpx.Response(
                    200, json={'data': {'state': 'running'}}))) as daemon:
                server = create_server(read_spec(), 'http://sandboxd:8070', 'rest-key',
                                       client=daemon, enabled=EXPECTED_TOOLS, events=service)
                app = create_http_app(server, 'key', service)
                headers = {'Authorization': 'Bearer key', 'Accept': 'application/json, text/event-stream'}
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                        base_url='http://localhost', headers=headers) as a, httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url='http://localhost', headers=headers) as b:
                        async def rpc(client, request_id, name, args):
                            response = await client.post('/', json={'jsonrpc':'2.0', 'id': request_id,
                                'method':'tools/call', 'params': {'name': name, 'arguments': args}})
                            self.assertEqual(response.status_code, 200)
                            payload = json.loads(next(line[6:] for line in response.text.splitlines()
                                                 if line.startswith('data: '))) if 'text/event-stream' in response.headers['content-type'] else response.json()
                            self.assertFalse(payload.get('error'), payload)
                            result = payload['result']
                            self.assertFalse(result.get('isError'), result)
                            return result['structuredContent']

                        for client, aid in ((a, A), (b, B)):
                            registered = await rpc(client, aid, 'agent_register',
                                {'sandbox_id': SID, 'agent_id': aid, 'receive_mode': 'poll'})
                            self.assertTrue(registered['accepts_messages'])
                        waiting = asyncio.create_task(rpc(b, 'wait', 'agent_wait', {'agent_id': B}))
                        try:
                            async with asyncio.timeout(5):
                                while service.agents.heartbeat(B)['connection_status'] != 'waiting':
                                    await asyncio.sleep(0.01)
                            sent = await rpc(a, 'send', 'agent_send', {'from_agent': A, 'to': B, 'message': 'PONG'})
                            received = await asyncio.wait_for(waiting, 5)
                            self.assertEqual(received['messages'][0]['message_id'], sent['message_id'])
                            self.assertEqual(received['messages'][0]['message'], 'PONG')
                            self.assertEqual(service.agents.heartbeat(B)['connection_status'], 'busy')
                            await rpc(b, 'ack', 'agent_ack', {'agent_id': B, 'message_ids': [sent['message_id']]})
                        finally:
                            if not waiting.done():
                                waiting.cancel()
                                await asyncio.gather(waiting, return_exceptions=True)
