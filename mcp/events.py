"""Opt-in MCP Events for the single authenticated bridge principal.

The bridge watches jobs, not the ChatGPT client. SQLite retains subscriptions,
tracked jobs and the delivery outbox across restarts. Workers never receive
callback URLs or signing secrets.
"""
import asyncio
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import ssl
import time
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from starlette.responses import JSONResponse

LOG = logging.getLogger(__name__)
EVENT = 'sandbox.job.completed'
REQUIRED_TOOLS = frozenset({'sandbox_exec_async', 'sandbox_job_status', 'sandbox_inspect'})
TERMINAL = frozenset({'succeeded', 'failed', 'cancelled', 'interrupted'})
MAX_TTL = 7 * 86400
MAX_SUBSCRIPTIONS = 100
MAX_JOBS = 4096
MAX_OUTBOX = 8192
MAX_ATTEMPTS = 6
MAX_REQUEST = 16 * 1024 * 1024
ID = r'^[A-Za-z0-9_-]{1,128}$'
JOB_ID = r'^job_[a-f0-9]{32}$'
DEFINITION = {
    'name': EVENT,
    'description': ('An asynchronous job reaches a terminal state. Subscribe by sandbox_id before '
                    'launching jobs, or filter a known running job by job_id. Read logs separately. '
                    'No historical replay.'),
    'delivery': ['webhook'],
    'inputSchema': {'type': 'object', 'properties': {
        'sandbox_id': {'type': 'string', 'pattern': ID, 'description': 'Sandbox to monitor.'},
        'job_id': {'type': 'string', 'pattern': JOB_ID, 'description': 'Optional specific async job.'}},
        'required': ['sandbox_id'], 'additionalProperties': False},
    'payloadSchema': {'type': 'object', 'properties': {
        'sandbox_id': {'type': 'string'}, 'job_id': {'type': 'string'},
        'state': {'type': 'string', 'enum': sorted(TERMINAL)},
        'exit_code': {'type': 'integer', 'minimum': 0, 'maximum': 255}},
        'required': ['sandbox_id', 'job_id', 'state'], 'additionalProperties': False},
}


class EventError(Exception):
    def __init__(self, code, message, reason=None):
        super().__init__(message)
        self.code, self.reason = code, reason


def invalid(message='Invalid event arguments'):
    return EventError(-32602, message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace('+00:00', 'Z')


def signing_key(value):
    if not isinstance(value, str) or not value.startswith('whsec_') or len(value) > 100:
        raise invalid('Invalid webhook signing secret')
    try:
        key = base64.b64decode(value[6:], validate=True)
    except (ValueError, TypeError):
        raise invalid('Invalid webhook signing secret') from None
    if not 24 <= len(key) <= 64:
        raise invalid('Invalid webhook signing secret length')
    return key


def signed_headers(sub_id, event_id, body, keys, now=None):
    stamp = str(int(time.time() if now is None else now))
    message = event_id.encode() + b'.' + stamp.encode() + b'.' + body
    signatures = ['v1,' + base64.b64encode(hmac.digest(key, message, 'sha256')).decode()
                  for key in keys]
    return {'Content-Type': 'application/json', 'webhook-id': event_id,
            'webhook-timestamp': stamp, 'webhook-signature': ' '.join(signatures),
            'X-MCP-Subscription-Id': sub_id}


def callback_parts(url):
    if (not isinstance(url, str) or not 1 <= len(url) <= 4096
            or any(ord(c) <= 32 or ord(c) >= 127 for c in url) or '\\' in url):
        raise invalid('Invalid HTTPS callback URL')
    try:
        parts = urlsplit(url)
        if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.fragment or parts.port not in (None, 443)
                or '%' in parts.hostname or url.endswith('#')):
            raise ValueError
    except ValueError:
        raise invalid('Callback must use HTTPS on port 443 without credentials or fragments') from None
    return parts


def public_addresses(host):
    """Resolve once and fail closed if any answer is not publicly routable."""
    addresses = list(dict.fromkeys(row[4][0] for row in
        socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)))
    if not addresses:
        raise ValueError('No callback address')
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and (
                ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.is_site_local
                or ip in ipaddress.ip_network('64:ff9b::/96')
                or ip in ipaddress.ip_network('64:ff9b:1::/48')):
            raise ValueError('IPv6 transition address not allowed')
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
            raise ValueError('Non-public callback address')
    return addresses


class PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to a validated numeric IP while authenticating the URL hostname."""
    def __init__(self, host, address):
        super().__init__(host, port=443, timeout=5, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def post_webhook(url, body, headers):
    parts = callback_parts(url)
    addresses = public_addresses(parts.hostname)
    target = parts.path or '/'
    if parts.query:
        target += '?' + parts.query
    # No proxy environment, redirects or unvalidated DNS resolution.
    last_error = None
    for address in addresses[:3]:
        conn = PinnedHTTPS(parts.hostname, address)
        try:
            conn.request('POST', target, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read(65537)
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            conn.close()
    raise last_error or OSError('Callback unavailable')


class Events:
    def __init__(self, path, principal, *, interval=3, sender=post_webhook, clock=time.time):
        self.owner = hashlib.sha256(principal.encode()).hexdigest()
        self.interval, self.sender, self.clock = interval, sender, clock
        self.jobs = self.rest = self.task = None
        self.verified = {}
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        path.chmod(0o600)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY, owner TEXT NOT NULL, sandbox TEXT NOT NULL,
                job TEXT NOT NULL, url TEXT NOT NULL, secret BLOB NOT NULL,
                previous BLOB, rotate_until REAL NOT NULL, expires REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs (
                owner TEXT NOT NULL, sandbox TEXT NOT NULL, job TEXT PRIMARY KEY,
                created REAL NOT NULL, checked REAL NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS outbox (
                sub TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
                event TEXT NOT NULL, body BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                due REAL NOT NULL, PRIMARY KEY(sub,event));
        """)
        # Gateway bearer rotation invalidates all old subscriptions and jobs.
        with self.db:
            self.db.execute('DELETE FROM subscriptions WHERE owner != ?', (self.owner,))
            self.db.execute('DELETE FROM jobs WHERE owner != ?', (self.owner,))

    def bind(self, jobs, rest):
        self.jobs, self.rest = jobs, rest

    def start(self):
        self.task = asyncio.create_task(self.run())

    async def stop(self):
        if self.task:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task
        self.db.close()

    def prune(self, now):
        self.db.execute('DELETE FROM subscriptions WHERE expires <= ?', (now,))
        self.db.execute('DELETE FROM jobs WHERE created <= ?', (now - MAX_TTL,))
        self.db.execute('UPDATE subscriptions SET previous=NULL WHERE rotate_until <= ?', (now,))

    def identity(self, params):
        if not isinstance(params, dict) or params.get('name') != EVENT:
            raise invalid('Unknown event name')
        args, delivery = params.get('arguments'), params.get('delivery')
        if not isinstance(args, dict) or set(args) - {'sandbox_id', 'job_id'}:
            raise invalid()
        sid, jid = args.get('sandbox_id'), args.get('job_id', '')
        if (not isinstance(sid, str) or not re.fullmatch(ID, sid)
                or not isinstance(jid, str) or ('job_id' in args and not re.fullmatch(JOB_ID, jid))):
            raise invalid()
        if not isinstance(delivery, dict) or delivery.get('mode') != 'webhook':
            raise invalid('Only webhook delivery is supported')
        url = delivery.get('url')
        callback_parts(url)
        sub_id = 'sub_' + hashlib.sha256(canonical([self.owner, EVENT, args, url]).encode()).hexdigest()
        return sub_id, sid, jid, url, delivery

    async def inspect(self, sid):
        return await asyncio.wait_for(self.rest('GET', '/sandboxes/' + sid), timeout=15)

    @staticmethod
    def http_error(exc, code):
        return str(exc).startswith('sandboxd HTTP ' + str(code) + ':')

    async def verify(self, sub_id, url, key):
        now = self.clock()
        cache_key = (url, hashlib.sha256(key).digest())
        if self.verified.get(cache_key, 0) > now:
            return
        challenge = secrets.token_urlsafe(32)
        event_id = 'msg_verification_' + secrets.token_hex(16)
        body = canonical({'type': 'verification', 'challenge': challenge}).encode()
        try:
            status, response = await asyncio.to_thread(self.sender, url, body,
                signed_headers(sub_id, event_id, body, [key], now))
            received = json.loads(response).get('challenge')
            if (not 200 <= status < 300 or not isinstance(received, str)
                    or not hmac.compare_digest(received.encode(), challenge.encode())):
                raise ValueError
        except (TimeoutError, socket.timeout):
            raise EventError(-32015, 'Callback verification failed', 'timeout') from None
        except Exception:
            raise EventError(-32015, 'Callback verification failed', 'challenge_failed') from None
        self.verified = {k: t for k, t in self.verified.items() if t > now}
        if len(self.verified) >= MAX_SUBSCRIPTIONS:
            self.verified.clear()
        self.verified[cache_key] = now + 300

    async def subscribe(self, params):
        sub_id, sid, jid, url, delivery = self.identity(params)
        key = signing_key(delivery.get('secret'))
        ttl = params.get('ttlMs')
        if ttl is not None and (type(ttl) is not int or ttl <= 0):
            raise invalid('ttlMs must be a positive integer or null')
        ttl = 86400 if ttl is None else min(MAX_TTL * 1000, max(60000, ttl)) / 1000
        now = self.clock()
        with self.db:
            self.prune(now)
        existing = self.db.execute('SELECT * FROM subscriptions WHERE id=?', (sub_id,)).fetchone()
        try:
            sandbox = await self.inspect(sid)
            if sandbox.get('state') != 'running':
                raise ValueError
        except Exception:
            raise EventError(-32602, 'Sandbox is unavailable or unauthorized') from None
        if jid and not existing and not self.db.execute(
                'SELECT 1 FROM jobs WHERE owner=? AND sandbox=? AND job=?',
                (self.owner, sid, jid)).fetchone():
            raise invalid('Unknown tracked job; subscribe by sandbox_id before launching it')
        if not existing and self.db.execute('SELECT count(*) FROM subscriptions').fetchone()[0] >= MAX_SUBSCRIPTIONS:
            raise EventError(-32000, 'Subscription limit reached')
        await self.verify(sub_id, url, key)
        now = self.clock()
        expires = now + ttl
        with self.db:
            self.prune(now)
            existing = self.db.execute('SELECT * FROM subscriptions WHERE id=?', (sub_id,)).fetchone()
            if not existing and self.db.execute('SELECT count(*) FROM subscriptions').fetchone()[0] >= MAX_SUBSCRIPTIONS:
                raise EventError(-32000, 'Subscription limit reached')
            previous, rotate_until = None, 0
            if existing:
                if existing['secret'] != key:
                    previous, rotate_until = existing['secret'], now + 300
                elif existing['rotate_until'] > now:
                    previous, rotate_until = existing['previous'], existing['rotate_until']
            self.db.execute("""INSERT INTO subscriptions VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET secret=excluded.secret, previous=excluded.previous,
                rotate_until=excluded.rotate_until, expires=excluded.expires""",
                (sub_id, self.owner, sid, jid, url, key, previous, rotate_until, expires))
        return {'id': sub_id, 'refreshBefore': timestamp(expires), 'cursor': None,
                'truncated': params.get('cursor') is not None}

    async def dispatch(self, method, params):
        if not isinstance(params, dict):
            raise invalid('Invalid params')
        if method == 'events/list':
            if params.get('cursor') is not None:
                raise invalid('No further event pages')
            return {'events': [DEFINITION]}
        if method == 'events/subscribe':
            return await self.subscribe(params)
        if method == 'events/unsubscribe':
            sub_id, *_ = self.identity(params)
            with self.db:
                self.db.execute('DELETE FROM subscriptions WHERE id=? AND owner=?', (sub_id, self.owner))
            return {}
        raise EventError(-32601, 'Unknown event method')

    def track(self, result):
        """Do not break existing job execution if tracking fails."""
        try:
            now = self.clock()
            with self.db:
                self.prune(now)
                if self.db.execute('SELECT count(*) FROM jobs').fetchone()[0] >= MAX_JOBS:
                    raise RuntimeError('Job tracking limit')
                self.db.execute('INSERT INTO jobs(owner,sandbox,job,created) VALUES(?,?,?,?)',
                    (self.owner, result['sandbox_id'], result['job_id'], now))
        except Exception:
            LOG.warning('Unable to track async job for MCP Events')
            result['event_tracking'] = 'unavailable'
        return result

    def observe(self, result):
        """Atomically enqueue once for current subscribers, then retire the job."""
        state = result.get('state')
        if state not in TERMINAL:
            return result
        sid, jid, now = result['sandbox_id'], result['job_id'], self.clock()
        data = {'sandbox_id': sid, 'job_id': jid, 'state': state}
        code = result.get('exit_code')
        if type(code) is int and 0 <= code <= 255:
            data['exit_code'] = code
        event_id = 'evt_' + hashlib.sha256((sid + ':' + jid).encode()).hexdigest()
        body = canonical({'eventId': event_id, 'name': EVENT, 'timestamp': timestamp(now),
                          'data': data, 'cursor': None}).encode()
        try:
            with self.db:
                self.prune(now)
                if not self.db.execute('SELECT 1 FROM jobs WHERE owner=? AND sandbox=? AND job=?',
                                        (self.owner, sid, jid)).fetchone():
                    return result
                subs = self.db.execute("""SELECT id FROM subscriptions WHERE owner=? AND sandbox=?
                    AND (job='' OR job=?) AND expires>?""", (self.owner, sid, jid, now)).fetchall()
                count = self.db.execute('SELECT count(*) FROM outbox').fetchone()[0]
                if count + len(subs) > MAX_OUTBOX:
                    raise RuntimeError('Event outbox full')
                self.db.executemany('INSERT OR IGNORE INTO outbox(sub,event,body,due) VALUES(?,?,?,?)',
                    [(sub['id'], event_id, body, now) for sub in subs])
                self.db.execute('DELETE FROM jobs WHERE job=? AND owner=?', (jid, self.owner))
        except Exception:
            LOG.warning('Unable to enqueue terminal job event; monitor will retry')
        return result

    def revoke_sandbox(self, sid):
        with self.db:
            self.db.execute('DELETE FROM subscriptions WHERE owner=? AND sandbox=?', (self.owner, sid))
            self.db.execute('DELETE FROM jobs WHERE owner=? AND sandbox=?', (self.owner, sid))

    async def check_job(self, row):
        sid, jid = row['sandbox'], row['job']
        with self.db:
            self.db.execute('UPDATE jobs SET checked=? WHERE job=?', (self.clock(), jid))
        try:
            sandbox = await self.inspect(sid)
            if sandbox.get('state') in ('stopped', 'failed'):
                result = {'sandbox_id': sid, 'job_id': jid, 'state': 'interrupted'}
            elif sandbox.get('state') == 'running':
                result = await asyncio.wait_for(self.jobs.status(sid, jid), timeout=20)
            else:
                return
        except Exception as exc:
            if self.http_error(exc, 401) or self.http_error(exc, 403):
                self.revoke_sandbox(sid)
                return
            if not self.http_error(exc, 404):
                return  # Transient daemon/file failure; do not invent a terminal state.
            result = {'sandbox_id': sid, 'job_id': jid, 'state': 'interrupted'}
        self.observe(result)

    async def deliver(self, sub_id, event_id):
        row = self.db.execute("""SELECT o.*,s.secret,s.previous,s.rotate_until,s.url,s.expires,s.sandbox
            FROM outbox o JOIN subscriptions s ON s.id=o.sub WHERE o.sub=? AND o.event=?
            AND s.owner=? AND s.expires>?""", (sub_id, event_id, self.owner, self.clock())).fetchone()
        if not row:
            return
        # Recheck the shared daemon principal. A vanished sandbox is expected
        # for terminal jobs; authorization failures must stop delivery.
        try:
            await self.inspect(row['sandbox'])
        except Exception as exc:
            if self.http_error(exc, 401) or self.http_error(exc, 403):
                self.revoke_sandbox(row['sandbox'])
                return
            if not self.http_error(exc, 404):
                self.retry(row)
                return
        # Unsubscribe/refresh can occur while inspect awaits; reload before sending.
        row = self.db.execute("""SELECT o.*,s.secret,s.previous,s.rotate_until,s.url,s.expires
            FROM outbox o JOIN subscriptions s ON s.id=o.sub WHERE o.sub=? AND o.event=?
            AND s.owner=? AND s.expires>?""", (sub_id, event_id, self.owner, self.clock())).fetchone()
        if not row:
            return
        now = self.clock()
        keys = [row['secret']]
        if row['previous'] and row['rotate_until'] > now:
            keys.append(row['previous'])
        try:
            status, _ = await asyncio.to_thread(self.sender, row['url'], row['body'],
                signed_headers(sub_id, event_id, row['body'], keys, now))
        except Exception:
            status = 503
        with self.db:
            if status == 410:
                self.db.execute('DELETE FROM subscriptions WHERE id=?', (sub_id,))
            elif 200 <= status < 300 or (status not in (408, 429) and status < 500):
                self.db.execute('DELETE FROM outbox WHERE sub=? AND event=?', (sub_id, event_id))
            else:
                self.retry(row)

    def retry(self, row):
        attempts = row['attempts'] + 1
        with self.db:
            if attempts >= MAX_ATTEMPTS:
                self.db.execute('DELETE FROM outbox WHERE sub=? AND event=?', (row['sub'], row['event']))
                LOG.warning('MCP event delivery exhausted retries')
            else:
                self.db.execute('UPDATE outbox SET attempts=?,due=? WHERE sub=? AND event=?',
                    (attempts, self.clock() + min(300, 5 * 2 ** (attempts - 1)), row['sub'], row['event']))

    async def step(self):
        now = self.clock()
        with self.db:
            self.prune(now)
        pending = self.db.execute('SELECT sub,event FROM outbox WHERE due<=? ORDER BY due LIMIT 16', (now,)).fetchall()
        await asyncio.gather(*(self.deliver(r['sub'], r['event']) for r in pending))
        watched = self.db.execute("""SELECT j.* FROM jobs j WHERE EXISTS (
            SELECT 1 FROM subscriptions s WHERE s.owner=j.owner AND s.sandbox=j.sandbox
            AND (s.job='' OR s.job=j.job) AND s.expires>?) ORDER BY j.checked LIMIT 16""", (now,)).fetchall()
        # Jobs.status serializes shell/session operations; don't bypass its lock.
        for row in watched:
            await self.check_job(row)

    async def run(self):
        while True:
            try:
                await self.step()
            except Exception:
                LOG.warning('MCP Events monitor iteration failed')
            await asyncio.sleep(self.interval)


def advertise(server):
    """FastMCP 2.14.x uses the SDK's extra-allow ServerCapabilities model."""
    original = server._mcp_server.get_capabilities

    def capabilities(*args, **kwargs):
        result = original(*args, **kwargs)
        result.events = {}
        return result

    server._mcp_server.get_capabilities = capabilities


class EventsMiddleware:
    """Handle the draft events RPCs at the same authenticated MCP endpoint.

    All other requests are replayed unchanged to FastMCP. The SDK version
    pinned by this project does not dispatch these extension methods itself.
    """
    def __init__(self, app, service):
        self.app, self.service = app, service

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'POST' or scope['path'] != '/':
            return await self.app(scope, receive, send)
        chunks, size = [], 0
        while True:
            message = await receive()
            if message['type'] != 'http.request':
                return
            chunk = message.get('body', b'')
            size += len(chunk)
            if size > MAX_REQUEST:
                return await JSONResponse({'error': 'Request too large'}, status_code=413)(scope, receive, send)
            chunks.append(chunk)
            if not message.get('more_body', False):
                break
        body = b''.join(chunks)
        try:
            request = json.loads(body)
        except (ValueError, RecursionError):
            request = None
        method = request.get('method') if isinstance(request, dict) else None
        if isinstance(method, str) and method.startswith('events/'):
            request_id = request.get('id')
            try:
                if len(body) > 65536:
                    raise invalid('Event request too large')
                if not any(k.lower() == b'content-type' and v.lower().split(b';', 1)[0].strip() == b'application/json'
                           for k, v in scope['headers']):
                    raise EventError(-32600, 'Expected application/json')
                if request.get('jsonrpc') != '2.0' or type(request_id) not in (int, str):
                    request_id = None
                    raise EventError(-32600, 'Invalid JSON-RPC request')
                result = await self.service.dispatch(method, request.get('params', {}))
                response = {'jsonrpc': '2.0', 'id': request_id, 'result': result}
            except EventError as exc:
                error = {'code': exc.code, 'message': str(exc)}
                if exc.reason:
                    error['data'] = {'reason': exc.reason}
                response = {'jsonrpc': '2.0', 'id': request_id, 'error': error}
            except Exception:
                LOG.warning('MCP event RPC failed')
                response = {'jsonrpc': '2.0', 'id': request_id,
                            'error': {'code': -32603, 'message': 'Internal event error'}}
            return await JSONResponse(response)(scope, receive, send)

        async def replay():
            nonlocal body
            if body is not None:
                value, body = body, None
                return {'type': 'http.request', 'body': value, 'more_body': False}
            return await receive()

        return await self.app(scope, replay, send)
