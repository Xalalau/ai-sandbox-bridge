"""Exercise the new helpers against a temporary fake sandbox REST adapter."""
import asyncio
import io
import json
import os
from pathlib import Path
import signal
import shlex
import stat
import subprocess
import tempfile
import unittest
import zipfile

from extras import ArchiveLimits, Jobs, apply_patch, export_zip, image_mime, import_zip, search_files, zip_plan
from transfer import TransferError


class ArchiveLimitTest(unittest.TestCase):
    def test_member_limit_follows_expanded_limit(self):
        limits = ArchiveLimits(expanded=100 * 1024 * 1024, entries=10000)
        self.assertEqual(limits.single_file, limits.expanded)
        self.assertEqual(limits.entries, 10000)
        with self.assertRaises(ValueError):
            ArchiveLimits(expanded=0)


class FakeFiles:
    def __init__(self, root):
        self.root = Path(root)

    def target(self, sid, path):
        assert sid == 'sbx_1'
        p = Path(path)
        assert p.resolve().is_relative_to(self.root.resolve()), p
        return p

    def put(self, sid, path, data, mode=None):
        self.target(sid,path).write_bytes(data)
        if mode:
            self.target(sid,path).chmod(int(mode,8))

    def get(self, sid, path, limit):
        try:
            data = self.target(sid,path).read_bytes()
        except OSError:
            raise TransferError('Fake file not available') from None
        if len(data)>limit:
            raise TransferError('Fake file exceeds limit')
        return data


class FakeREST:
    """Only for tests: execute trusted fixture commands locally, inside a temp dir."""
    def __init__(self, root):
        self.root = root
        self.files = FakeFiles(root)
        self.sessions = {}
        self.counter = 0
        self.calls = []

    async def __call__(self, method, path, body=None, *, params=None):
        self.calls.append((method,path,body,params))
        if path.endswith('/files/mkdir'):
            self.files.target('sbx_1',body['path']).mkdir()
            return {}
        if path.endswith('/files/list'):
            ret = []
            for p in self.files.target('sbx_1',params['path']).iterdir():
                kind = 'symlink' if p.is_symlink() else 'dir' if p.is_dir() else 'file'
                ret.append({'name':p.name,'type':kind,'size':p.lstat().st_size,'mode':'%04o'%(p.stat().st_mode&0o777)})
            return ret
        if path.endswith('/sessions'):
            if method == 'GET':
                return [{'id':s,'state':'idle'} for s in self.sessions]
            self.counter+=1
            s=f'ses_{self.counter}'
            self.sessions[s]={'cwd':body.get('cwd',self.root),'pgid':None}
            return {'id':s,'state':'idle'}
        if '/sessions/' in path and method == 'DELETE':
            item=self.sessions.pop(path.rsplit('/',1)[-1],None)
            if item and item['pgid']:
                try: os.killpg(item['pgid'], signal.SIGKILL)
                except ProcessLookupError: pass
            return {}
        if path.endswith('/exec'):
            args=body.get('argv') or ['/bin/sh','-c',body['command']]
            cwd=body.get('cwd',self.root)
            session = path.split('/')[-2] if '/sessions/' in path else None
            if session: cwd=self.sessions[session]['cwd']
            # A real daemon keeps the session's shell; this mock models its process group.
            p=subprocess.Popen(args,cwd=cwd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            if session: self.sessions[session]['pgid']=p.pid
            data=body.get('stdin','').encode()
            out,err=await asyncio.to_thread(p.communicate,data,10)
            return {'exit_code':p.returncode,'stdout':out.decode('utf-8','replace'),'stderr':err.decode('utf-8','replace'),'timed_out':False}
        raise AssertionError((method,path,body))

    def cleanup(self):
        for item in self.sessions.values():
            if item['pgid']:
                try: os.killpg(item['pgid'],signal.SIGKILL)
                except ProcessLookupError: pass


def archive(entries):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        for name,data in entries:
            z.writestr(name,data)
    return buf.getvalue()


class ExtrasTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=self.temp.name
        self.rest=FakeREST(self.root)
        self.addCleanup(self.rest.cleanup)
        self.limits=ArchiveLimits(expanded=1024*1024,entries=32,single_file=1024*1024)

    async def test_zip_roundtrip_and_no_overwrite(self):
        data=archive([('src/main.bin',b'\x00\xff'),('empty/',b''),('hello.txt',b'hello')])
        dest=self.root+'/project'
        result=await import_zip(self.rest,self.rest.files,'sbx_1',dest,data,self.limits)
        self.assertEqual(result['files'],2)
        self.assertEqual(Path(dest+'/src/main.bin').read_bytes(),b'\x00\xff')
        self.assertTrue(Path(dest+'/empty').is_dir())
        with self.assertRaisesRegex(TransferError,'new directory'):
            await import_zip(self.rest,self.rest.files,'sbx_1',dest,data,self.limits)
        Path(dest+'/link').symlink_to('hello.txt')
        zipped,meta=await export_zip(self.rest,self.rest.files,'sbx_1',dest,self.limits,1024*1024)
        self.assertEqual(meta['skipped'],['link'])
        with zipfile.ZipFile(io.BytesIO(zipped)) as z:
            self.assertEqual(z.read('src/main.bin'),b'\x00\xff')
            self.assertIn('empty/',z.namelist())
            self.assertNotIn('link',z.namelist())
        with self.assertRaises(TransferError):
            await export_zip(self.rest,self.rest.files,'sbx_1',dest,self.limits,20)

    async def test_reject_malicious_archives_before_mkdir(self):
        link=zipfile.ZipInfo('link')
        link.create_system=3
        link.external_attr=(stat.S_IFLNK|0o777)<<16
        for entries in [[('../outside',b'x')],[('/absolute',b'x')],[('a\\b',b'x')],[(link,b'/tmp')],[('a',b'x'),('a/b',b'x')],[('a',b'x'*(1024*1024+1))]]:
            with self.assertRaises(TransferError):
                await import_zip(self.rest,self.rest.files,'sbx_1',self.root+'/reject',archive(entries),self.limits)
            self.assertFalse(Path(self.root+'/reject').exists())
        self.assertFalse(self.rest.calls)

    def test_image_mime(self):
        for data,mime in [(b'\x89PNG\r\n\x1a\n','image/png'),(b'\xff\xd8\xff','image/jpeg'),(b'GIF89a','image/gif'),(b'RIFF1234WEBP','image/webp')]:
            self.assertEqual(image_mime(data),mime)
        with self.assertRaises(TransferError): image_mime(b'<svg/>')

    async def test_job_complete_and_incremental_logs(self):
        jobs=Jobs(self.rest,self.rest.files,self.root+'/jobs')
        j=await jobs.start('sbx_1',"printf 'abcdef'; printf 'ghij' >&2; exit 7")
        self.assertEqual(j['state'],'submitted')
        for _ in range(100):
            s=await jobs.status('sbx_1',j['job_id'])
            if s['state']!='running': break
            await asyncio.sleep(.01)
        self.assertEqual(s['state'],'failed')
        self.assertEqual(s['exit_code'],7)
        self.assertNotIn(j['session_id'],self.rest.sessions)
        first=await jobs.logs('sbx_1',j['job_id'],0,4)
        second=await jobs.logs('sbx_1',j['job_id'],first['next_offset'],10)
        self.assertTrue(first['has_more'])
        self.assertEqual(first['text']+second['text'],'abcdefghij')
        self.assertFalse(second['has_more'])
        # State is durable across a new MCP helper instance, while sandbox lives.
        self.assertEqual((await Jobs(self.rest,self.rest.files,self.root+'/jobs').status('sbx_1',j['job_id']))['exit_code'],7)

    async def test_job_exit_marker_created_during_pid_probe(self):
        # Reproduce the race deterministically: the worker publishes its exit
        # marker and disappears after the first marker check but before kill -0.
        for code in (0, 7):
            with self.subTest(exit_code=code):
                job_id = 'job_' + f'{code:032x}'
                jobs = Jobs(self.rest, self.rest.files, self.root+'/race-jobs')
                p = jobs.paths(job_id)
                Path(p['dir']).mkdir(parents=True)
                session = await self.rest('POST', '/sandboxes/sbx_1/sessions', {})
                session_id = session['id']
                Path(p['meta']).write_text(json.dumps({'session_id': session_id}))
                Path(p['pid']).write_text('12345\n')
                probes = []

                async def race_rest(method, path, body=None, *, params=None):
                    if method == 'POST' and path.endswith('/exec') and 'kill -0' in body.get('command', ''):
                        probes.append(True)
                        # A shell function replaces the liveness probe only in
                        # this fixture, without depending on scheduler timing.
                        tmp = shlex.quote(p['exit']+'.tmp')
                        done = shlex.quote(p['exit'])
                        prefix = f'kill() {{ printf "%s\\n" {code} > {tmp} && mv -f -- {tmp} {done}; return 1; }}; '
                        body = dict(body, command=prefix+body['command'])
                    return await self.rest(method, path, body, params=params)

                jobs.rest = race_rest
                state = await jobs.status('sbx_1', job_id)
                self.assertEqual(probes, [True])
                self.assertEqual(state['state'], 'succeeded' if code == 0 else 'failed')
                self.assertEqual(state['exit_code'], code)
                self.assertNotIn(session_id, self.rest.sessions)

    async def test_job_missing_exit_marker_is_interrupted(self):
        jobs = Jobs(self.rest, self.rest.files, self.root+'/missing-jobs')
        job_id = 'job_' + 'f'*32
        p = jobs.paths(job_id)
        Path(p['dir']).mkdir(parents=True)
        session = await self.rest('POST', '/sandboxes/sbx_1/sessions', {})
        Path(p['meta']).write_text(json.dumps({'session_id': session['id']}))
        # No PID or exit marker means the worker never started or was interrupted.
        state = await jobs.status('sbx_1', job_id)
        self.assertEqual(state['state'], 'interrupted')
        self.assertNotIn('exit_code', state)
        self.assertNotIn(session['id'], self.rest.sessions)

    async def test_job_cancel(self):
        jobs=Jobs(self.rest,self.rest.files,self.root+'/jobs')
        j=await jobs.start('sbx_1','printf ready; sleep 30')
        self.assertEqual((await jobs.status('sbx_1',j['job_id']))['state'],'running')
        s=await jobs.cancel('sbx_1',j['job_id'])
        self.assertEqual(s['state'],'cancelled')
        self.assertNotIn(j['session_id'],self.rest.sessions)
        self.assertEqual((await jobs.status('sbx_1',j['job_id']))['state'],'cancelled')
        with self.assertRaises(TransferError): await jobs.status('sbx_1','../../bad')

    async def test_patch_and_search(self):
        f=Path(self.root,'a.txt');f.write_text('hello\n')
        patch='--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-hello\n+world\n'
        dry=await apply_patch(self.rest,'sbx_1',self.root,patch,dry_run=True)
        self.assertFalse(dry['applied']);self.assertEqual(dry['check']['exit_code'],0)
        self.assertEqual(f.read_text(),'hello\n')
        result=await apply_patch(self.rest,'sbx_1',self.root,patch)
        self.assertTrue(result['applied']);self.assertEqual(f.read_text(),'world\n')
        matches=await search_files(self.rest,'sbx_1',self.root,'world')
        self.assertEqual(matches['grep_exit_code'],0)
        self.assertEqual(matches['matches'],[self.root+'/a.txt:1:world'])
        f.write_text('world\nworld\nworld\n')
        matches=await search_files(self.rest,'sbx_1',self.root,'world',max_results=1)
        self.assertTrue(matches['truncated']);self.assertEqual(len(matches['matches']),1)

if __name__=='__main__': unittest.main()
