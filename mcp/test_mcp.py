"""Build-time integration tests: actual build-time OpenAPI + real FastMCP + mock REST."""
import base64
import json
import unittest
from unittest.mock import Mock

import httpx
from fastmcp import Client
from mcp.types import EmbeddedResource
from server import create_server, read_spec
from whitelist import EXPECTED_TOOLS, guarded_client
from agents import AGENT_TOOLS


class MCPTest(unittest.IsolatedAsyncioTestCase):
    async def test_discovery_calls_and_binary_roundtrip(self):
        seen = []
        def daemon(request):
            self.assertEqual(request.headers['Authorization'], 'Bearer test-rest-key')
            body = json.loads(request.content) if request.content else None
            seen.append((request.method, request.url.path, body))
            if request.url.path.endswith('/exec'):
                data = {'exit_code':0,'stdout':'ok\n','stderr':'','timed_out':False}
            elif request.url.path.endswith('/sessions'):
                data = {'id':'ses_1','state':'idle'}
            else:
                data = {'id':'sbx_1'}
            return httpx.Response(200, json={'data':data,'message':'OK'})
        base = 'http://sandboxd:8070'
        blob = b'\x00\xff\x80test\x00'
        files = Mock()
        files.get.return_value = blob
        async with guarded_client(base,'test-rest-key',transport=httpx.MockTransport(daemon)) as http:
            server = create_server(read_spec(),base,'test-rest-key',client=http,files=files,
                attachment_fetch=lambda *_:blob, enabled=EXPECTED_TOOLS)
            async with Client(server) as c:
                tools = {t.name:t for t in await c.list_tools()}
                self.assertEqual(set(tools), EXPECTED_TOOLS - AGENT_TOOLS)
                self.assertEqual(tools['sandbox_upload_file'].meta['openai/fileParams'],['file'])
                self.assertTrue(tools['sandbox_stats'].annotations.readOnlyHint)
                self.assertTrue(tools['sandbox_destroy'].annotations.destructiveHint)
                preview_id = tools['sandbox_revoke_preview'].inputSchema['properties']['id']
                self.assertEqual(preview_id['minLength'], 48)
                self.assertEqual(preview_id['maxLength'], 48)
                self.assertEqual(preview_id['pattern'], '^[0-9a-fA-F]{48}$')
                # The real OpenAPI converter should expose flattened body fields.
                for name,args in [('sandbox_capacity',{}),('sandbox_create',{'image':'alpine','ttl_seconds':28800}),
                        ('sandbox_exec',{'sandbox_id':'sbx_1','command':'echo ok'}),
                        ('sandbox_session_create',{'sandbox_id':'sbx_1'}),
                        ('sandbox_preview',{'sandbox_id':'sbx_1','port':8000}),
                        ('sandbox_revoke_preview',{'sandbox_id':'sbx_1','id':'ab'*24}),
                        ('sandbox_restore',{'snapshot_id':'snap_1'})]:
                    out = await c.call_tool(name,args)
                    self.assertFalse(out.is_error, name)
                self.assertIn(('POST','/api/v1/sandboxes',{'image':'alpine','ttl_seconds':28800}),seen)
                self.assertIn(('POST','/api/v1/sandboxes/sbx_1/exec',{'command':'echo ok'}),seen)
                self.assertIn(('POST','/api/v1/sandboxes/sbx_1/previews',{'port':8000}),seen)
                self.assertIn(('DELETE','/api/v1/sandboxes/sbx_1/previews',{'id':'ab'*24}),seen)
                self.assertIn(('POST','/api/v1/sandboxes',{'snapshot_id':'snap_1'}),seen)
                upload = await c.call_tool('sandbox_upload_file',{'sandbox_id':'sbx_1','path':'/tmp/blob.bin',
                    'file':{'download_url':'https://files.oaiusercontent.com/test','file_id':'file_test'}})
                self.assertFalse(upload.is_error)
                files.put.assert_called_with('sbx_1','/tmp/blob.bin',blob,mode='0644')
                export = await c.call_tool('sandbox_download_file',{'sandbox_id':'sbx_1','path':'/tmp/blob.bin'})
                self.assertFalse(export.is_error)
                content = next(x for x in export.content if isinstance(x,EmbeddedResource))
                self.assertEqual(base64.b64decode(content.resource.blob),blob)

    async def test_preview_lifecycle(self):
        # The real daemon returns a 48-character hex capability ID, not a
        # sandbox ID. Exercise the complete lifecycle with that wire contract.
        preview_id = 'ab' * 24
        entry = {'id': preview_id, 'port': 8000,
                 'url': 'https://' + preview_id + '.preview.example.com/',
                 'expires_at': '2099-01-01T00:00:00Z'}
        active = {}
        seen = []

        def daemon(request):
            self.assertEqual(request.headers['Authorization'], 'Bearer test-rest-key')
            self.assertEqual(request.url.path, '/api/v1/sandboxes/sbx_1/previews')
            body = json.loads(request.content) if request.content else None
            seen.append((request.method, body))
            if request.method == 'POST':
                self.assertEqual(body, {'port': 8000})
                active[preview_id] = entry
                return httpx.Response(201, json={'code': 201, 'data': entry})
            if request.method == 'GET':
                return httpx.Response(200, json={'code': 200, 'data': list(active.values())})
            self.assertEqual(request.method, 'DELETE')
            self.assertEqual(body, {'id': preview_id})
            del active[preview_id]
            return httpx.Response(200, json={'code': 200, 'data': {}})

        base = 'http://sandboxd:8070'
        enabled = frozenset({'sandbox_preview', 'sandbox_list_previews', 'sandbox_revoke_preview'})
        async with guarded_client(base, 'test-rest-key', enabled=enabled,
                                  transport=httpx.MockTransport(daemon)) as http:
            server = create_server(read_spec(), base, 'test-rest-key', client=http, enabled=enabled)
            async with Client(server) as c:
                opened = await c.call_tool('sandbox_preview', {'sandbox_id': 'sbx_1', 'port': 8000})
                self.assertFalse(opened.is_error)
                returned_id = opened.structured_content['data']['id']
                self.assertEqual(returned_id, preview_id)
                listed = await c.call_tool('sandbox_list_previews', {'sandbox_id': 'sbx_1'})
                self.assertEqual(listed.structured_content['data'], [entry])
                for invalid in ('smoke-test-nonexistent', 'g' * 48):
                    bad = await c.call_tool('sandbox_revoke_preview',
                        {'sandbox_id': 'sbx_1', 'id': invalid}, raise_on_error=False)
                    self.assertTrue(bad.is_error)
                self.assertEqual(seen, [('POST', {'port': 8000}), ('GET', None)])
                closed = await c.call_tool('sandbox_revoke_preview',
                    {'sandbox_id': 'sbx_1', 'id': returned_id})
                self.assertFalse(closed.is_error)
                listed = await c.call_tool('sandbox_list_previews', {'sandbox_id': 'sbx_1'})
                self.assertEqual(listed.structured_content['data'], [])

    async def test_runtime_selection(self):
        base='http://sandboxd:8070'
        for enabled in (frozenset(), frozenset({'sandbox_upload_file'}),
                        frozenset({'sandbox_capacity','sandbox_view_image','sandbox_job_status'})):
            server=create_server(read_spec(),base,'test-rest-key',enabled=enabled)
            async with Client(server) as c:
                tools={t.name:t for t in await c.list_tools()}
                self.assertEqual(set(tools),enabled)
                if 'sandbox_upload_file' in enabled:
                    self.assertEqual(tools['sandbox_upload_file'].meta['openai/fileParams'],['file'])



if __name__ == '__main__':
    unittest.main()
