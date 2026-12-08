import json
import unittest
from pathlib import Path

import httpx
from whitelist import (ROUTES, FIX_PREFIX, PREFIX, EXPECTED_TOOLS, filter_spec, check_request,
                       enabled_tools, allowed_operations, http_patterns, RAW_FILE_ROUTES, READ, WRITE)


def fixture():
    paths = {}
    for method, path, name in ROUTES:
        route = path if (method, path) in FIX_PREFIX else PREFIX + path
        parameters = [{'in': 'path', 'name': x, 'required': True, 'schema': {'type':'string'}}
                      for x in ('id','session_id') if '{'+x+'}' in route]
        paths.setdefault(route, {})[method.lower()] = {'summary': name, 'parameters': parameters,
            'responses': {'200': {'description': 'OK'}}}
    paths['/api/v1/settings/cloud-storage'] = {'put': {'summary':'dangerous'}}
    paths['/api/v1/images/{name}'] = {'delete': {'summary':'dangerous'}}
    paths['/api/v1/sandboxes/{id}/files']['put'] = {'summary':'raw upload'}
    paths['/api/v1/sandboxes/{id}/files']['get'] = {'summary':'raw download'}
    return {'openapi':'3.0.0','info':{'title':'test','version':'1'},'paths':paths}


class WhitelistTest(unittest.TestCase):
    def test_exact_tools(self):
        spec = filter_spec(fixture(), 'http://sandboxd:8070')
        names = {op['operationId'] for methods in spec['paths'].values() for op in methods.values()}
        self.assertEqual(names, {name for _,_,name in ROUTES})
        self.assertEqual(len(names), 28)
        self.assertEqual(len(EXPECTED_TOOLS), 52)
        self.assertTrue(all(p.startswith(PREFIX+'/') for p in spec['paths']))
        self.assertNotIn('/api/v1/settings/cloud-storage',spec['paths'])
        self.assertEqual(set(spec['paths']['/api/v1/sandboxes/{sandbox_id}/previews']), {'get','post','delete'})
        revoke = spec['paths']['/api/v1/sandboxes/{sandbox_id}/previews']['delete']
        schema = revoke['requestBody']['content']['application/json']['schema']
        self.assertEqual(schema['required'], ['id'])
        self.assertEqual(schema['properties']['id']['pattern'], '^[0-9a-fA-F]{48}$')
        self.assertEqual(schema['properties']['id']['minLength'], 48)
        self.assertEqual(schema['properties']['id']['maxLength'], 48)
        self.assertEqual(set(spec['paths']['/api/v1/sandboxes/{sandbox_id}/files']), {'delete'})
        self.assertEqual(spec['paths']['/api/v1/sandboxes/{sandbox_id}']['get']['parameters'][0]['name'],'sandbox_id')

    def test_env_policy(self):
        self.assertEqual(enabled_tools({}), EXPECTED_TOOLS)
        self.assertEqual(len(enabled_tools({'MCP_EVENTS_ENABLED': 'false'})), 43)
        self.assertEqual(enabled_tools({'MCP_TOOL_WHITELIST':'none'}), set())
        self.assertEqual(enabled_tools({'MCP_TOOL_WHITELIST':''}), set())
        self.assertEqual(enabled_tools({'MCP_TOOL_WHITELIST':'sandbox_capacity, sandbox_upload_file',
                                        'MCP_TOOL_BLACKLIST':'sandbox_capacity'}), {'sandbox_upload_file'})
        self.assertNotIn('sandbox_preview', enabled_tools({'MCP_TOOL_BLACKLIST':'sandbox_preview'}))
        for env in [{'MCP_TOOL_WHITELIST':'typo'}, {'MCP_TOOL_BLACKLIST':'sandbox_screenshot'}]:
            with self.assertRaises(ValueError): enabled_tools(env)
        enabled=enabled_tools({'MCP_TOOL_WHITELIST':'sandbox_capacity,sandbox_download_file'})
        filtered=filter_spec(fixture(),'http://sandboxd:8070',enabled)
        self.assertEqual(set(filtered['paths']),{'/api/v1/capacity'})
        ops=allowed_operations(enabled)
        self.assertIn(READ,ops)
        self.assertNotIn(WRITE,ops)
        self.assertEqual(len(ops),2)
        patterns=http_patterns(ops-set(RAW_FILE_ROUTES))
        with self.assertRaises(httpx.RequestError):
            check_request(httpx.Request('POST','http://sandboxd:8070/api/v1/sandboxes'),
                          'http://sandboxd:8070','secret',patterns)

    def test_missing_fails_closed(self):
        spec = fixture()
        del spec['paths']['/api/v1/capacity']
        with self.assertRaisesRegex(ValueError, 'Missing whitelisted'):
            filter_spec(spec, 'http://sandboxd:8070')

    def test_http_guard(self):
        base = 'http://sandboxd:8070'
        for method, path, *_ in ROUTES:
            kwargs = {'json': {'id': 'ab' * 24}} if method == 'DELETE' and path.endswith('/previews') else {}
            r = httpx.Request(method, base+PREFIX+path.replace('{id}','sbx_123').replace('{session_id}','ses_123'), **kwargs)
            check_request(r, base, 'secret')
            self.assertEqual(r.headers['Authorization'],'Bearer secret')
        for body in ({}, {'id':'short'}, {'id':'g'*48}, {'id':123}, ['ab'*24]):
            with self.assertRaisesRegex(httpx.RequestError, '48 hexadecimal'):
                check_request(httpx.Request('DELETE',base+'/api/v1/sandboxes/sbx_1/previews',json=body),base,'secret')
        for method, path in [('PUT','/api/v1/settings/cloud-storage'),('DELETE','/api/v1/images/alpine'),
                ('DELETE','/api/v1/snapshots/snap_123'),('GET','/api/v1/sandboxes/sbx_1/terminal'),
                ('GET','/api/v1/sandboxes/%2e%2e%2fsettings/cloud-storage'),('GET','/api/v1/sandboxes/a%2fb'),
                ('GET','/api/v1/sandboxes/a%252fb'),('GET','/api/v1/sandboxes/sbx_1/exec/stream')]:
            with self.assertRaises(httpx.RequestError):
                check_request(httpx.Request(method,base+path),base,'secret')
        with self.assertRaises(httpx.RequestError):
            check_request(httpx.Request('GET','https://example.com/api/v1/capacity'),base,'secret')

    @unittest.skipUnless(Path('/app/openapi.json').exists(),'requires converted upstream Swagger (run in Docker build)')
    def test_actual_spec(self):
        spec = filter_spec(json.loads(Path('/app/openapi.json').read_text()), 'http://sandboxd:8070')
        self.assertEqual({o['operationId'] for p in spec['paths'].values() for o in p.values()}, {n for _,_,n in ROUTES})


if __name__ == '__main__':
    unittest.main()
