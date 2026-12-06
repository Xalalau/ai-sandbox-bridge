"""Read-only live smoke test; never creates or changes a sandbox."""
import asyncio
import os

import httpx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from whitelist import enabled_tools


async def main():
    expected=enabled_tools()
    url='http://127.0.0.1:8114/'
    async with httpx.AsyncClient(trust_env=False) as c:
        r=await c.post(url,json={'jsonrpc':'2.0','id':1,'method':'tools/list'})
        assert r.status_code==401, r.status_code
        print('OK: unauthenticated requests rejected')
    async with Client(StreamableHttpTransport(url,headers={'Authorization':'Bearer '+os.environ['MCP_API_KEY']})) as c:
        tools={t.name:t for t in await c.list_tools()}
        assert set(tools)==expected, {'missing':sorted(expected-set(tools)),'extra':sorted(set(tools)-expected)}
        for name in ('sandbox_upload_file','sandbox_upload_archive'):
            if name in expected:
                assert tools[name].meta['openai/fileParams']==['file']
        assert 'sandbox_screenshot' not in tools
        print(f'OK: exact whitelist, {len(tools)} tools, file metadata')
        for name in ('sandbox_capacity','sandbox_list_images','sandbox_list'):
            if name not in expected:
                continue
            result=await c.call_tool(name,{})
            assert not result.is_error,name
            print(f'OK: {name} -> sandboxd REST')
        print('\n'.join(sorted(tools)))


if __name__=='__main__':
    asyncio.run(main())
