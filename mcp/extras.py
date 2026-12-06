"""Bounded archive, job and command helpers. No host-side extraction or execution."""
import asyncio
import base64
import binascii
import io
import json
import posixpath
import re
import shlex
import stat
import uuid
import zipfile
from dataclasses import dataclass

from transfer import TransferError


def checked_id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value):
        raise TransferError('Invalid sandbox/session ID')
    return value


def directory(path):
    if not isinstance(path, str) or not path.startswith('/') or len(path) > 4096 or any(ord(c) < 32 for c in path):
        raise TransferError('Use an absolute sandbox directory path without control characters')
    if any(part in ('.', '..') for part in path.split('/')):
        raise TransferError('Use a canonical absolute path, without . or ..')
    return '/' + posixpath.normpath(path).lstrip('/')


def entry_name(name):
    # Portable ZIP names: no absolute paths, traversal, Windows drive/ADS or control chars.
    if not isinstance(name, str) or not name or len(name) > 4096 or name.startswith('/') or '\\' in name or ':' in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise TransferError('Unsafe ZIP entry name')
    parts = name.rstrip('/').split('/')
    if any(p in ('', '.', '..') for p in parts):
        raise TransferError('Unsafe ZIP entry path')
    return '/'.join(parts)


@dataclass
class ArchiveLimits:
    expanded: int = 64 * 1024 * 1024
    entries: int = 2048
    single_file: int | None = None

    def __post_init__(self):
        # The expanded archive limit also bounds individual members by default.
        if self.single_file is None:
            self.single_file = self.expanded
        if min(self.expanded, self.entries, self.single_file) <= 0:
            raise ValueError('Archive limits must be positive integers')


@dataclass
class ZipPlan:
    dirs: list
    files: list
    total: int


def zip_plan(z, limits):
    members = z.infolist()
    if len(members) > limits.entries:
        raise TransferError('ZIP exceeds archive entry limit')
    dirs, files, seen = set(), {}, set()
    total = 0
    for info in members:
        # orig_filename preserves embedded NULs that ZipInfo.filename may truncate.
        name = entry_name(info.orig_filename)
        if name in seen:
            raise TransferError('ZIP contains duplicate entries')
        seen.add(name)
        mode = (info.external_attr >> 16) & 0xffff
        kind = stat.S_IFMT(mode)
        is_dir = info.is_dir()
        if kind not in (0, stat.S_IFDIR if is_dir else stat.S_IFREG):
            raise TransferError('ZIP symlinks and special files are not supported')
        if info.flag_bits & 1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise TransferError('Encrypted or unsupported ZIP compression')
        for index in range(1, len(name.split('/'))):
            dirs.add('/'.join(name.split('/')[:index]))
        if is_dir:
            if info.file_size:
                raise TransferError('ZIP directory has unexpected content')
            dirs.add(name)
        else:
            total += info.file_size
            if info.file_size > limits.single_file or total > limits.expanded:
                raise TransferError('ZIP exceeds expanded size limit')
            files[name] = (info, '0755' if mode & 0o111 else '0644')
        if len(dirs) + len(files) > limits.entries:
            raise TransferError('ZIP exceeds archive entry limit including implicit directories')
    if dirs.intersection(files):
        raise TransferError('ZIP has a file/directory path conflict')
    return ZipPlan(sorted(dirs, key=lambda x: (x.count('/'), x)), list(files.items()), total)


def read_zip_member(z, info, limit):
    with z.open(info) as source:
        data = source.read(min(info.file_size, limit) + 1)
        if len(data) != info.file_size or len(data) > limit or source.read(1):
            raise TransferError('ZIP member size mismatch')
        return data


async def run_command(rest, sandbox_id, *, command=None, argv=None, cwd=None, stdin=None, timeout=30):
    body = {'timeout_seconds': timeout}
    if command is not None:
        body['command'] = command
    else:
        body['argv'] = argv
    if cwd is not None:
        body['cwd'] = directory(cwd)
    if stdin is not None:
        body['stdin'] = stdin
    result = await rest('POST', f'/sandboxes/{checked_id(sandbox_id)}/exec', body)
    if not isinstance(result, dict) or 'exit_code' not in result:
        raise TransferError('Invalid command response from sandboxd')
    return result


def command_ok(result, message):
    if result.get('exit_code') != 0 or result.get('timed_out'):
        detail = str(result.get('stderr') or result.get('stdout') or '')[:1200]
        raise TransferError(f'{message}: {detail}')
    return result


async def import_zip(rest, files, sid, dest, data, limits):
    sid = checked_id(sid)
    dest = directory(dest)
    if dest == '/':
        raise TransferError('Archive destination must be a new directory, not /')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            plan = zip_plan(z, limits)
            if any(len(posixpath.join(dest, p)) > 4096 for p in plan.dirs + [p for p, _ in plan.files]):
                raise TransferError('Expanded ZIP path is too long')
            # Validate every CRC and actual length before creating anything. At most one member in RAM.
            for _, (info, _) in plan.files:
                await asyncio.to_thread(read_zip_member, z, info, limits.single_file)
            command_ok(await run_command(rest, sid, argv=['mkdir', '-m', '0755', '--', dest]),
                       'Destination must be a new directory with an existing parent')
            try:
                for name in plan.dirs:
                    await rest('POST', f'/sandboxes/{sid}/files/mkdir',
                               {'path': posixpath.join(dest, name), 'parents': False, 'mode': '0755'})
                for name, (info, mode) in plan.files:
                    content = await asyncio.to_thread(read_zip_member, z, info, limits.single_file)
                    await asyncio.to_thread(files.put, sid, posixpath.join(dest, name), content, mode=mode)
            except Exception as exc:
                raise TransferError(f'Archive import stopped; a partially populated directory may remain at {dest}') from exc
            return {'sandbox_id': sid, 'path': dest, 'files': len(plan.files), 'directories': len(plan.dirs), 'expanded_bytes': plan.total}
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, UnicodeError, EOFError, OSError) as exc:
        if isinstance(exc, TransferError):
            raise
        raise TransferError('Invalid or unsupported ZIP archive') from None


class BoundedBuffer(io.BytesIO):
    def __init__(self, limit):
        super().__init__()
        self.limit = limit

    def write(self, data):
        if self.tell() + len(data) > self.limit:
            raise TransferError(f'ZIP output exceeds download limit ({self.limit} bytes)')
        return super().write(data)


async def export_zip(rest, files, sid, root, limits, download_limit):
    sid = checked_id(sid)
    root = directory(root)
    buffer = BoundedBuffer(download_limit)
    pending = [(root, '')]
    count = total = 0
    skipped = []
    seen = set()
    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        while pending:
            current, relative = pending.pop()
            entries = await rest('GET', f'/sandboxes/{sid}/files/list', params={'path': current})
            if not isinstance(entries, list):
                raise TransferError('Invalid directory listing from sandboxd')
            for entry in entries:
                name = entry_name(entry.get('name', ''))
                if '/' in name:
                    raise TransferError('Invalid directory entry from sandboxd')
                child = posixpath.join(current, name)
                rel = posixpath.join(relative, name)
                if rel in seen or len(child) > 4096:
                    raise TransferError('Duplicate or oversized archive path')
                seen.add(rel)
                count += 1
                if count > limits.entries:
                    raise TransferError('Directory exceeds archive entry limit')
                kind = entry.get('type')
                if kind == 'dir':
                    z.writestr(rel + '/', b'')
                    pending.append((child, rel))
                elif kind == 'file':
                    remaining = min(limits.single_file, limits.expanded - total)
                    size = entry.get('size')
                    if not isinstance(size, int) or size < 0 or size > remaining:
                        raise TransferError('Directory exceeds archive expanded size limit')
                    content = await asyncio.to_thread(files.get, sid, child, remaining)
                    total += len(content)
                    info = zipfile.ZipInfo(rel)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    try:
                        executable = int(entry.get('mode', '0644'), 8) & 0o111
                    except (ValueError, TypeError):
                        executable = False
                    info.create_system = 3
                    info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
                    z.writestr(info, content)
                else:
                    skipped.append(rel)
    return buffer.getvalue(), {'entries': count, 'expanded_bytes': total, 'skipped': skipped}


def image_mime(data):
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png'
    if data.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'
    if data.startswith((b'GIF87a', b'GIF89a')):
        return 'image/gif'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp'
    raise TransferError('Supported image formats: PNG, JPEG, GIF, WebP. Convert other formats inside the sandbox.')


class Jobs:
    """Each job owns a sandbox shell session; state/logs live inside the sandbox.

    No background task on the MCP host. Polling a finished job reaps its session.
    A sandbox is the trust/lifetime boundary; in-sandbox code may change job files.
    """
    def __init__(self, rest, files, root='/tmp/.sandboxd-mcp-jobs'):
        self.rest, self.files, self.root = rest, files, root
        self.lock = asyncio.Lock()

    def paths(self, job_id):
        if not re.fullmatch(r'job_[a-f0-9]{32}', job_id):
            raise TransferError('Invalid job ID')
        d = self.root + '/' + job_id
        return {key: d + '/' + val for key, val in {'meta':'meta.json', 'pid':'pid', 'exit':'exit_code', 'log':'output.log', 'cancel':'cancelled'}.items()} | {'dir':d}

    async def start(self, sid, command, cwd=None):
        sid = checked_id(sid)
        if not command.strip() or len(command.encode('utf-8')) > 64000:
            raise TransferError('Command must contain 1–64000 UTF-8 bytes')
        if cwd is not None:
            cwd = directory(cwd)
        job_id = 'job_' + uuid.uuid4().hex
        p = self.paths(job_id)
        q = shlex.quote
        async with self.lock:
            command_ok(await run_command(self.rest, sid, command=f'umask 077; mkdir -p -- {q(self.root)} && mkdir -- {q(p["dir"])}'), 'Could not create job directory')
            session = await self.rest('POST', f'/sandboxes/{sid}/sessions', {'cwd': cwd} if cwd else {})
            session_id = checked_id(session.get('id'))
            try:
                await asyncio.to_thread(self.files.put, sid, p['meta'], json.dumps({'session_id': session_id}).encode(), mode='0600')
                # The worker writes an atomic exit marker after the child returns.
                worker = f'sh -c {q(command)}; rc=$?; printf "%s\\n" "$rc" > {q(p["exit"]+".tmp")} && mv -f -- {q(p["exit"]+".tmp")} {q(p["exit"])}; exit "$rc"'
                launch = f'umask 077; sh -c {q(worker)} > {q(p["log"])} 2>&1 </dev/null &\npid=$!\nprintf "%s\\n" "$pid" > {q(p["pid"])} && printf "%s\\n" "$pid"'
                result = await self.rest('POST', f'/sandboxes/{sid}/sessions/{session_id}/exec', {'command': launch, 'timeout_seconds':30})
                command_ok(result, 'Job launch failed')
                pid = int(str(result.get('stdout','')).strip())
                if pid <= 0:
                    raise TransferError('Invalid job PID returned')
            except BaseException:
                try:
                    await self.rest('DELETE', f'/sandboxes/{sid}/sessions/{session_id}')
                except Exception:
                    pass
                raise
        return {'sandbox_id':sid,'job_id':job_id,'session_id':session_id,'pid':pid,'log_path':p['log'],'state':'submitted','note':'Poll sandbox_job_status; sandbox TTL and idle limits still apply.'}

    async def metadata(self, sid, p):
        try:
            raw = await asyncio.to_thread(self.files.get, checked_id(sid), p['meta'], 4096)
            return checked_id(json.loads(raw)['session_id'])
        except (KeyError, ValueError, TypeError, TransferError):
            raise TransferError('Job metadata not available; check job ID and whether the sandbox is running') from None

    async def state(self, sid, p):
        q = shlex.quote
        # Only a numeric, positive PID is ever passed to kill -0. Cancellation uses
        # the daemon session API, never an unchecked PID.
        # A worker can publish its exit marker and disappear between the first
        # marker check and kill -0. Always recheck terminal markers after the
        # liveness probe, before reporting an interruption or cleaning up.
        command = (f'report_terminal() {{ if [ -f {q(p["exit"])} ]; then printf "finished "; cat -- {q(p["exit"])}; return 0; '
                   f'elif [ -f {q(p["cancel"])} ]; then echo cancelled; return 0; fi; return 1; }}; '
                   'if report_terminal; then :; '
                   f'elif [ -r {q(p["pid"])} ]; then pid=$(cat -- {q(p["pid"])}); '
                   'case "$pid" in ""|*[!0-9]*) report_terminal || echo interrupted;; *) '
                   'if [ "$pid" -gt 0 ] && kill -0 "$pid" 2>/dev/null; then report_terminal || echo running; '
                   'else report_terminal || echo interrupted; fi;; esac; '
                   'else report_terminal || echo interrupted; fi')
        result = command_ok(await run_command(self.rest, sid, command=command), 'Could not inspect job')
        text = str(result.get('stdout','')).strip()
        if text in ('cancelled','running','interrupted'):
            return {'state':text}
        match = re.fullmatch(r'finished ([0-9]{1,3})', text)
        if match and int(match[1]) <= 255:
            code = int(match[1])
            return {'state':'succeeded' if code == 0 else 'failed', 'exit_code':code}
        raise TransferError('Invalid job status marker')

    async def close_if_present(self, sid, session_id):
        sessions = await self.rest('GET', f'/sandboxes/{sid}/sessions')
        if not isinstance(sessions, list):
            raise TransferError('Invalid shell session list')
        if any(s.get('id') == session_id for s in sessions):
            await self.rest('DELETE', f'/sandboxes/{sid}/sessions/{session_id}')

    async def status(self, sid, job_id):
        sid, p = checked_id(sid), self.paths(job_id)
        async with self.lock:
            session_id = await self.metadata(sid, p)
            state = await self.state(sid, p)
            if state['state'] == 'running':
                sessions = await self.rest('GET', f'/sandboxes/{sid}/sessions')
                if not any(s.get('id') == session_id and s.get('state') in ('idle','busy') for s in sessions):
                    state = await self.state(sid, p)
                    if state['state'] == 'running':
                        state = {'state':'interrupted'}
            if state['state'] != 'running':
                try:
                    await self.close_if_present(sid, session_id)
                except Exception:
                    state['session_cleanup_pending'] = True
            return {'sandbox_id':sid,'job_id':job_id,'session_id':session_id, **state}

    async def cancel(self, sid, job_id):
        sid, p = checked_id(sid), self.paths(job_id)
        async with self.lock:
            session_id = await self.metadata(sid, p)
            state = await self.state(sid, p)
            await self.close_if_present(sid, session_id)
            # Preserve an exit code if the command finished before cancellation.
            final = await self.state(sid, p)
            if state['state'] == 'running' and final['state'] not in ('succeeded','failed','cancelled'):
                await asyncio.to_thread(self.files.put, sid, p['cancel'], b'1\n', mode='0600')
                final = {'state':'cancelled'}
            return {'sandbox_id':sid,'job_id':job_id,'session_id':session_id, **final}

    async def logs(self, sid, job_id, offset=0, limit=16384):
        sid, p = checked_id(sid), self.paths(job_id)
        await self.metadata(sid, p)
        if not 0 <= offset <= 2**53-1 or not 1 <= limit <= 65536:
            raise TransferError('offset must be nonnegative; limit must be 1–65536 bytes')
        q = shlex.quote(p['log'])
        # Base64 only on the internal REST hop to retain byte offsets and UTF-8 boundaries.
        command = f'test -r {q} || exit 1; tail -c +{offset+1} -- {q} | head -c {limit+1} | base64'
        out = command_ok(await run_command(self.rest, sid, command=command), 'Could not read job log')
        if out.get('stdout_truncated') or out.get('truncated'):
            raise TransferError('Daemon truncated log chunk; retry with a smaller limit')
        try:
            raw = base64.b64decode(''.join(str(out.get('stdout','')).split()), validate=True)
        except (ValueError, binascii.Error):
            raise TransferError('Invalid log data') from None
        if len(raw) > limit + 1:
            raise TransferError('Unexpected log chunk size')
        data = raw[:limit]
        return {'sandbox_id':sid,'job_id':job_id,'offset':offset,'next_offset':offset+len(data),'has_more':len(raw)>limit,'text':data.decode('utf-8','replace')}


async def apply_patch(rest, sid, cwd, patch, strip=1, dry_run=False):
    if not patch.strip() or len(patch.encode('utf-8')) > 1024*1024 or not 0 <= strip <= 10:
        raise TransferError('Provide a unified diff up to 1 MiB and strip in 0–10')
    # Check first; GNU and Alpine BusyBox patch both support --dry-run.
    argv = ['patch', '-p'+str(strip)]
    check = await run_command(rest, sid, argv=argv+['--dry-run'], cwd=cwd, stdin=patch, timeout=60)
    if check.get('exit_code') != 0 or check.get('timed_out') or dry_run:
        return {'applied':False,'dry_run':dry_run,'check':check}
    result = await run_command(rest, sid, argv=argv, cwd=cwd, stdin=patch, timeout=60)
    return {'applied':result.get('exit_code') == 0 and not result.get('timed_out'), 'result':result,
            'note':'Patch is not transactional; inspect changes if it failed.'}


async def search_files(rest, sid, root, pattern, regex=False, case_sensitive=True, max_results=100):
    root = directory(root)
    if not pattern or len(pattern.encode('utf-8')) > 4096 or '\x00' in pattern or not 1 <= max_results <= 200:
        raise TransferError('Provide a nonempty pattern up to 4096 bytes and max_results in 1–200')
    args = ['grep','-r','-n','-H','-E' if regex else '-F']
    if not case_sensitive:
        args.append('-i')
    args += ['-e',pattern,'--',root]
    command = '{ LC_ALL=C ' + shlex.join(args) + '; rc=$?; printf "\\n__grep_exit__=%s\\n" "$rc" >&2; } | cut -c 1-1024 | head -n ' + str(max_results+1)
    result = await run_command(rest, sid, command=command, timeout=30)
    lines = str(result.get('stdout','')).splitlines()
    stderr = str(result.get('stderr',''))
    match = re.search(r'\n__grep_exit__=(\d+)\s*$',stderr)
    code = int(match[1]) if match else None
    return {'sandbox_id':sid,'path':root,'matches':lines[:max_results],
            'truncated':len(lines)>max_results or bool(result.get('stdout_truncated') or result.get('timed_out')) or code == 141,
            'timed_out':bool(result.get('timed_out')), 'grep_exit_code':code,
            'warnings':(stderr[:match.start()] if match else stderr)[:2000]}
