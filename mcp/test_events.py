"""MCP Events protocol, durable outbox and isolated job lifecycle tests."""
import asyncio
import base64
import hmac
import os
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from events import (EVENT, Events, EventError, MAX_ATTEMPTS, callback_parts,
                    public_addresses, signed_headers, signing_key)
from extras import Jobs
from server import create_app, create_http_app, create_server, read_spec
from test_extras import FakeREST
from whitelist import EXPECTED_TOOLS

KEY = b'a' * 32
SECRET = 'whsec_' + base64.b64encode(KEY).decode()
NEW_KEY = b'b' * 32
NEW_SECRET = 'whsec_' + base64.b64encode(NEW_KEY).decode()
URL = 'https://receiver.example.com/events'
SID = 'sbx_1'
JID = 'job_' + '1' * 32


def params(sid=SID, job=None, url=URL, secret=SECRET, **kwargs):
    args = {'sandbox_id': sid}
    if job is not None:
        args['job_id'] = job
    return {'name': EVENT, 'arguments': args,
            'delivery': {'mode': 'webhook', 'url': url, 'secret': secret}, **kwargs}


class Receiver:
    def __init__(self):
        self.messages = []
        self.status = 200
        self.challenge_ok = True

    def __call__(self, url, body, headers):
        message = json.loads(body)
        self.messages.append((url, message, headers, body))
        if message.get('type') == 'verification':
            return 200, json.dumps({'challenge': message['challenge'] if self.challenge_ok else 'wrong'}).encode()
        return self.status, b'{}'

    @property
    def events(self):
        return [m for m in self.messages if 'eventId' in m[1]]


class EventTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'events.sqlite3'
        self.now = 1800000000
        self.receiver = Receiver()
        self.rest = AsyncMock(return_value={'id': SID, 'state': 'running'})
        self.jobs = AsyncMock()
        self.events = self.new_service()

    def new_service(self, owner='gateway-key'):
        service = Events(self.path, owner, clock=lambda: self.now, sender=self.receiver)
        service.bind(self.jobs, self.rest)
        return service

    async def asyncTearDown(self):
        await self.events.stop()

    def track(self, sid=SID, jid=JID):
        self.events.track({'sandbox_id': sid, 'job_id': jid})

    def terminal(self, sid=SID, jid=JID, code=0):
        return self.events.observe({'sandbox_id': sid, 'job_id': jid,
                                    'state': 'succeeded' if code == 0 else 'failed', 'exit_code': code})

    async def test_two_clients_receive_independent_events(self):
        second_url = 'https://second.example.com/events'
        first = await self.events.subscribe(params())
        second = await self.events.subscribe(params(url=second_url, secret=NEW_SECRET))
        self.assertNotEqual(first['id'], second['id'])
        self.track()
        self.terminal()
        await self.events.step()
        by_url = {m[0]: m for m in self.receiver.events}
        self.assertEqual(set(by_url), {URL, second_url})
        self.assertEqual(by_url[URL][1]['eventId'], by_url[second_url][1]['eventId'])
        for url, secret in ((URL, KEY), (second_url, NEW_KEY)):
            _, event, headers, body = by_url[url]
            expected = hmac.digest(secret, (headers['webhook-id'] + '.' +
                        headers['webhook-timestamp'] + '.').encode() + body, 'sha256')
            self.assertEqual(headers['webhook-signature'], 'v1,' + base64.b64encode(expected).decode())
        await self.events.dispatch('events/unsubscribe', params())
        self.track(jid='job_' + '2' * 32)
        self.terminal(jid='job_' + '2' * 32)
        await self.events.step()
        self.assertEqual(len(self.receiver.events), 3)
        self.assertEqual(self.receiver.events[-1][0], second_url)

    async def test_subscription_filter_and_durable_delivery(self):
        self.track()
        first = await self.events.subscribe(params(job=JID))
        self.assertIsNone(first['cursor'])
        self.assertFalse(first['truncated'])
        again = await self.events.subscribe(params(job=JID))
        self.assertEqual(first['id'], again['id'])
        self.assertEqual(len(self.receiver.messages), 1)
        other = 'job_' + '2' * 32
        self.track(jid=other)
        self.terminal(jid=other)
        self.terminal()
        self.terminal()
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 1)
        self.assertEqual(self.receiver.events, [])
        await self.events.stop()
        self.events = self.new_service()
        await self.events.step()
        self.assertEqual(len(self.receiver.events), 1)
        _, event, headers, body = self.receiver.events[0]
        self.assertEqual(event['data'], {'sandbox_id': SID, 'job_id': JID, 'state': 'succeeded', 'exit_code': 0})
        self.assertEqual(headers['X-MCP-Subscription-Id'], first['id'])
        self.assertEqual(event['eventId'], headers['webhook-id'])
        expected = hmac.digest(KEY, (headers['webhook-id'] + '.' + headers['webhook-timestamp'] + '.').encode() + body, 'sha256')
        self.assertEqual(headers['webhook-signature'], 'v1,' + base64.b64encode(expected).decode())
        await self.events.step()
        self.assertEqual(len(self.receiver.events), 1)

    async def test_monitor_detects_real_job_without_client_polling(self):
        root = self.temp.name
        rest = FakeREST(root)
        self.addCleanup(rest.cleanup)

        async def daemon(method, path, body=None, *, params=None):
            if method == 'GET' and path == '/sandboxes/' + SID:
                return {'id': SID, 'state': 'running'}
            return await rest(method, path, body, params=params)

        jobs = Jobs(daemon, rest.files, root=root + '/jobs')
        self.events.bind(jobs, daemon)
        await self.events.subscribe(params())
        result = self.events.track(await jobs.start(SID, 'printf "done"; exit 7'))
        self.events.interval = 0.05
        self.events.start()
        for _ in range(60):
            if self.receiver.events:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(len(self.receiver.events), 1)
        self.assertEqual(self.receiver.events[0][1]['data']['exit_code'], 7)
        self.assertEqual(self.receiver.events[0][1]['data']['job_id'], result['job_id'])
        self.assertEqual(self.receiver.events[0][1]['data']['state'], 'failed')
        self.assertEqual((await jobs.logs(SID, result['job_id']))['text'], 'done')
        self.assertFalse(rest.sessions)

    async def test_rotation_retry_and_unsubscribe(self):
        sub = await self.events.subscribe(params())
        self.track()
        self.terminal()
        rotated = await self.events.subscribe(params(secret=NEW_SECRET))
        self.assertEqual(rotated['id'], sub['id'])
        self.receiver.status = 503
        await self.events.step()
        first = self.receiver.events[-1]
        self.assertEqual(len(first[2]['webhook-signature'].split()), 2)
        self.now += 10
        self.receiver.status = 200
        await self.events.step()
        second = self.receiver.events[-1]
        self.assertEqual(first[1]['eventId'], second[1]['eventId'])
        self.assertEqual(first[3], second[3])
        self.assertNotEqual(first[2]['webhook-timestamp'], second[2]['webhook-timestamp'])
        self.track(jid='job_' + '2' * 32)
        self.terminal(jid='job_' + '2' * 32)
        unsub = params()
        del unsub['delivery']['secret']
        self.assertEqual(await self.events.dispatch('events/unsubscribe', unsub), {})
        self.assertEqual(await self.events.dispatch('events/unsubscribe', unsub), {})
        await self.events.step()
        self.assertEqual(len(self.receiver.events), 2)
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)

    async def test_expiration_and_revocation(self):
        await self.events.subscribe(params(ttlMs=60000))
        self.track()
        self.terminal()
        self.now += 61
        await self.events.step()
        self.assertEqual(self.receiver.events, [])
        await self.events.subscribe(params())
        self.track(jid='job_' + '3' * 32)
        self.terminal(jid='job_' + '3' * 32)
        self.rest.side_effect = RuntimeError('sandboxd HTTP 403: revoked')
        await self.events.step()
        self.assertEqual(self.receiver.events, [])
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM subscriptions').fetchone()[0], 0)

    async def test_owner_change_invalidates_subscriptions(self):
        await self.events.subscribe(params())
        self.track()
        self.terminal()
        await self.events.stop()
        self.events = self.new_service('rotated-gateway-key')
        await self.events.step()
        self.assertEqual(self.receiver.events, [])
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM subscriptions').fetchone()[0], 0)

    async def test_validation_and_callback_failure(self):
        for bad in (params(secret='bad'), params(sid='../bad'), params(url='http://example.com'),
                    params(job=JID), params(ttlMs=True), params(url='https://user@example.com/')):
            with self.assertRaises(EventError):
                await self.events.subscribe(bad)
        self.receiver.challenge_ok = False
        with self.assertRaises(EventError) as caught:
            await self.events.subscribe(params())
        self.assertEqual(caught.exception.code, -32015)
        self.assertEqual(caught.exception.reason, 'challenge_failed')
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM subscriptions').fetchone()[0], 0)

    async def test_retry_exhaustion_is_bounded(self):
        await self.events.subscribe(params())
        self.track()
        self.terminal()
        self.receiver.status = 503
        for _ in range(MAX_ATTEMPTS):
            await self.events.step()
            self.now += 301
        await self.events.step()
        self.assertEqual(len(self.receiver.events), MAX_ATTEMPTS)
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)
        self.assertEqual(len({e[1]['eventId'] for e in self.receiver.events}), 1)

    async def test_410_and_413_are_not_retried(self):
        for status in (413, 410):
            await self.events.subscribe(params())
            self.track()
            self.terminal()
            self.receiver.status = status
            await self.events.step()
            self.assertEqual(self.events.db.execute('SELECT count(*) FROM outbox').fetchone()[0], 0)
        self.assertEqual(len(self.receiver.events), 2)
        self.assertEqual(self.events.db.execute('SELECT count(*) FROM subscriptions').fetchone()[0], 0)

    async def test_interrupted_sandbox_is_reported(self):
        await self.events.subscribe(params())
        self.track()
        self.rest.side_effect = RuntimeError('sandboxd HTTP 404: missing')
        await self.events.step()
        await self.events.step()
        self.assertEqual(self.receiver.events[0][1]['data']['state'], 'interrupted')
        self.assertNotIn('exit_code', self.receiver.events[0][1]['data'])


class CallbackSecurityTests(unittest.TestCase):
    def test_public_ip_only(self):
        for address in ('127.0.0.1', '10.1.2.3', '169.254.169.254', '::1',
                        '::ffff:8.8.8.8', '64:ff9b::a00:1', 'fc00::1', '224.0.0.1', 'fe80::1'):
            with patch('events.socket.getaddrinfo', return_value=[(0, 0, 0, '', (address, 443))]):
                with self.assertRaises(ValueError):
                    public_addresses('example.com')
        with patch('events.socket.getaddrinfo', return_value=[
                (0, 0, 0, '', ('8.8.8.8', 443)), (0, 0, 0, '', ('127.0.0.1', 443))]):
            with self.assertRaises(ValueError):
                public_addresses('example.com')
        with patch('events.socket.getaddrinfo', return_value=[(0, 0, 0, '', ('8.8.8.8', 443))]):
            self.assertEqual(public_addresses('example.com'), ['8.8.8.8'])

    def test_url_and_signing_key_validation(self):
        for url in ('http://example.com', 'https://example.com:8080', 'https://example.com/#x',
                    'https://user:password@example.com', 'https://example.com/\r\nX:'):
            with self.assertRaises(EventError):
                callback_parts(url)
        self.assertEqual(signing_key(SECRET), KEY)
        headers = signed_headers('sub_x', 'evt_x', b'{}', [KEY, NEW_KEY], 123)
        self.assertEqual(len(headers['webhook-signature'].split()), 2)


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_default_on_and_explicit_off(self):
        with tempfile.TemporaryDirectory() as root:
            for override, expected in (({}, True), ({'MCP_EVENTS_ENABLED': 'false'}, False)):
                with patch.dict(os.environ, {'MCP_API_KEY': 'key', 'SANDBOXD_API_KEY': 'daemon-key',
                        'MCP_EVENTS_DB': str(Path(root) / 'events.sqlite3'), **override}, clear=True):
                    app = create_app()
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                                 base_url='http://localhost') as client:
                        response = await client.post('/', json={'jsonrpc': '2.0', 'id': 1,
                            'method': 'initialize', 'params': {'protocolVersion': '2025-03-26',
                            'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}}},
                            headers={'Authorization': 'Bearer key', 'Accept': 'application/json, text/event-stream'})
                        self.assertEqual(response.status_code, 200)
                        if 'text/event-stream' in response.headers['content-type']:
                            value = json.loads(next(line[6:] for line in response.text.splitlines()
                                                    if line.startswith('data: ')))
                        else:
                            value = response.json()
                        self.assertEqual('events' in value['result']['capabilities'], expected)

    async def test_http_discovery_auth_and_rpc(self):
        with tempfile.TemporaryDirectory() as root:
            service = Events(Path(root) / 'events.sqlite3', 'key', sender=Receiver())
            base = 'http://sandboxd:8070'
            async with httpx.AsyncClient(base_url=base, transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, json={'data': {'id': SID, 'state': 'running'}}))) as daemon:
                server = create_server(read_spec(), base, 'daemon-key', client=daemon,
                                       enabled=EXPECTED_TOOLS, events=service)
                app = create_http_app(server, 'key', service)
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                                 base_url='http://localhost') as client:
                        headers = {'Authorization': 'Bearer key', 'Accept': 'application/json, text/event-stream'}

                        async def rpc(method, arguments=None, authenticated=True):
                            return await client.post('/', json={'jsonrpc': '2.0', 'id': 1, 'method': method,
                                'params': arguments or {}}, headers=headers if authenticated else {})

                        denied = await rpc('events/list', authenticated=False)
                        self.assertEqual(denied.status_code, 401)
                        init = await rpc('initialize', {'protocolVersion': '2025-03-26',
                            'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}})
                        self.assertEqual(init.status_code, 200)
                        if 'text/event-stream' in init.headers['content-type']:
                            value = json.loads(next(line[6:] for line in init.text.splitlines() if line.startswith('data: ')))
                        else:
                            value = init.json()
                        self.assertEqual(value['result']['capabilities']['events'], {})
                        catalog = (await rpc('events/list')).json()['result']['events']
                        self.assertEqual({item['name'] for item in catalog}, {EVENT, 'agent.message.received'})
                        sub = (await rpc('events/subscribe', params())).json()['result']
                        self.assertTrue(sub['id'].startswith('sub_'))
                        self.assertEqual((await rpc('events/unsubscribe', params())).json()['result'], {})
                        self.assertEqual((await rpc('events/unknown')).json()['error']['code'], -32601)
                        tools = await rpc('tools/list')
                        self.assertEqual(tools.status_code, 200)
                        self.assertIn('sandbox_exec_async', tools.text)

    async def test_whitelist_blocks_events_if_job_tools_disabled(self):
        with tempfile.TemporaryDirectory() as root:
            service = Events(Path(root) / 'events.sqlite3', 'key')
            try:
                with self.assertRaisesRegex(ValueError, 'MCP Events requires'):
                    create_server(read_spec(), 'http://sandboxd:8070', 'daemon-key',
                                  enabled=frozenset(), events=service)
            finally:
                await service.stop()


if __name__ == '__main__':
    unittest.main()
