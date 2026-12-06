import hashlib
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from transfer import SandboxFiles, TransferError, read_bounded, resolve_public, rest_target, validate_url, env_limit


class TestTransfer(unittest.TestCase):
    def test_allowed_hosts(self):
        self.assertEqual(validate_url('https://oaisdmntprscus.blob.core.windows.net/a?sig=x', set())[1],
                         'oaisdmntprscus.blob.core.windows.net')
        for u in ('http://files.oaiusercontent.com/x', 'https://localhost/x',
                  'https://oaisdmntprscus.blob.core.windows.net.evil.com/x',
                  'https://files.oaiusercontent.com:444/x',
                  'https://files.oaiusercontent.com@evil.com/x', 'https://files.oaiusercontent.com/x\r\n'):
            with self.subTest(url=u), self.assertRaises(TransferError):
                validate_url(u, {'files.oaiusercontent.com'})

    def test_dns_rejects_private_and_loopback(self):
        for ip in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '::ffff:192.168.0.1', '224.0.0.1'):
            with self.subTest(ip=ip), patch('transfer.socket.getaddrinfo', return_value=[(None,None,None,None,(ip,443))]):
                with self.assertRaises(TransferError):
                    resolve_public('files.oaiusercontent.com')

    def test_bounded(self):
        self.assertEqual(read_bounded([b'\x00\xff', b'\xfe'], 3), b'\x00\xff\xfe')
        with self.assertRaises(TransferError):
            read_bounded([b'ab', b'cd'], 3)

    def test_environment_limits_have_no_fixed_ceiling(self):
        for key in ('FILE_UPLOAD_MAX_BYTES', 'FILE_DOWNLOAD_MAX_BYTES',
                    'FILE_ARCHIVE_MAX_EXPANDED_BYTES', 'FILE_IMAGE_MAX_BYTES'):
            with self.subTest(key=key), patch.dict('os.environ', {key: '104857600'}):
                self.assertEqual(env_limit(key, 1024), 104857600)
            with patch.dict('os.environ', {key: '0'}), self.assertRaises(RuntimeError):
                env_limit(key, 1024)
        with patch.dict('os.environ', {'FILE_ARCHIVE_MAX_ENTRIES': '10000'}):
            self.assertEqual(env_limit('FILE_ARCHIVE_MAX_ENTRIES', 2048), 10000)

    def test_target(self):
        self.assertEqual(rest_target('http://sandboxd:8070', 'sbx-1', '/tmp/a.zip'),
                         'http://sandboxd:8070/api/v1/sandboxes/sbx-1/files')
        for id, path in [('x/../y','/tmp/a'), ('x','relative'), ('x','/tmp/')]:
            with self.assertRaises(TransferError):
                rest_target('http://sandboxd:8070', id, path)

    def test_binary_rest_roundtrip(self):
        stored = {}
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_PUT(self):
                assert self.headers['Authorization'] == 'Bearer test-key'
                p = parse_qs(urlsplit(self.path).query)['path'][0]
                stored[p] = self.rfile.read(int(self.headers['Content-Length']))
                body = json.dumps({'data': {'size': len(stored[p])}}).encode()
                self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
            def do_GET(self):
                assert self.headers['Authorization'] == 'Bearer test-key'
                p = parse_qs(urlsplit(self.path).query)['path'][0]
                body = stored[p]
                self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
        srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True); thread.start()
        try:
            api = SandboxFiles(f'http://127.0.0.1:{srv.server_port}', 'test-key')
            data = bytes(range(256)) * 8
            api.put('sbx-1', '/tmp/a b+.zip', data)
            got = api.get('sbx-1', '/tmp/a b+.zip', 2048)
            self.assertEqual(hashlib.sha256(got).digest(), hashlib.sha256(data).digest())
            with self.assertRaises(TransferError):
                api.get('sbx-1', '/tmp/a b+.zip', 2047)
        finally:
            srv.shutdown(); srv.server_close(); thread.join()


if __name__ == '__main__': unittest.main()
