"""Binary transfer via sandboxd's private REST API. No public file endpoints."""
import http.client
import ipaddress
import os
import re
import socket
import ssl
import time
from urllib.parse import quote, urljoin, urlsplit

import httpx


class TransferError(Exception):
    pass


AZURE_OPENAI = re.compile(r"oaisdmntpr[a-z0-9]{0,14}\.blob\.core\.windows\.net")


def validate_url(url, allowed_hosts):
    if not url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise TransferError("Invalid attachment URL")
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        if (p.scheme != "https" or p.username is not None or p.password is not None
                or p.port not in (None, 443) or p.fragment):
            raise TransferError("Attachment URL must be HTTPS on port 443")
    except ValueError:
        raise TransferError("Invalid attachment URL") from None
    if not (host in allowed_hosts or AZURE_OPENAI.fullmatch(host)):
        raise TransferError(f"Attachment host is not allowed: {host[:200]}")
    return p, host


def resolve_public(host):
    addresses = list(dict.fromkeys(r[4][0] for r in socket.getaddrinfo(
        host, 443, type=socket.SOCK_STREAM)))
    if not addresses:
        raise TransferError("Attachment host has no addresses")
    for addr in addresses:
        ip = ipaddress.ip_address(addr)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
            raise TransferError("Attachment host resolves to a non-public address")
    return addresses


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, address, timeout):
        super().__init__(host, port=443, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        # Connect to the validated IP, but verify the certificate for the original hostname.
        raw = socket.create_connection((self.address, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def read_bounded(chunks, limit):
    result = bytearray()
    for chunk in chunks:
        if len(result) + len(chunk) > limit:
            raise TransferError(f"File exceeds {limit} bytes")
        result.extend(chunk)
    return bytes(result)


def check_length(headers, limit):
    length = headers.get("Content-Length")
    if length is not None:
        try:
            length = int(length)
        except ValueError:
            raise TransferError("Invalid Content-Length") from None
        if length < 0 or length > limit:
            raise TransferError(f"File exceeds {limit} bytes")
    return length


def fetch_attachment(url, limit, allowed_hosts):
    """Fetch only trusted attachment hosts, with DNS pinning and validated redirects."""
    deadline = time.monotonic() + 120
    for _ in range(4):
        p, host = validate_url(url, allowed_hosts)
        try:
            addresses = resolve_public(host)
        except (OSError, ValueError):
            raise TransferError("Could not resolve attachment host") from None
        conn = None
        for address in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransferError("Attachment fetch timed out")
            conn = PinnedHTTPS(host, address, min(15, remaining))
            try:
                conn.connect()
                break
            except OSError:
                conn.close()
                conn = None
        if conn is None:
            raise TransferError("Could not connect to attachment host")
        try:
            target = p.path or "/"
            if p.query:
                target += "?" + p.query
            conn.request("GET", target, headers={"Accept-Encoding": "identity"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                if not location:
                    raise TransferError("Invalid attachment redirect")
                url = urljoin(url, location)
                continue
            if resp.status != 200:
                raise TransferError(f"Attachment fetch failed (HTTP {resp.status})")
            if resp.getheader("Content-Encoding", "identity").lower() != "identity":
                raise TransferError("Unexpected attachment content encoding")
            length = check_length(resp.headers, limit)
            def chunks():
                while True:
                    if time.monotonic() > deadline:
                        raise TransferError("Attachment fetch timed out")
                    chunk = resp.read1(65536)
                    if not chunk:
                        return
                    yield chunk
            data = read_bounded(chunks(), limit)
            if length is not None and len(data) != length:
                raise TransferError("Incomplete attachment")
            return data
        except (OSError, http.client.HTTPException, ValueError):
            # Do not reveal signed URLs or their query strings in errors or logs.
            raise TransferError("Attachment fetch failed") from None
        finally:
            conn.close()
    raise TransferError("Too many attachment redirects")


def rest_target(base, sandbox_id, path):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sandbox_id):
        raise TransferError("Invalid sandbox ID")
    if not path.startswith("/") or "\x00" in path or path.endswith("/"):
        raise TransferError("Use an absolute file path inside the sandbox")
    return base.rstrip("/") + "/api/v1/sandboxes/" + quote(sandbox_id, safe="") + "/files"


class SandboxFiles:
    def __init__(self, base, key, *, allow_get=True, allow_put=True):
        self.base = base
        self.key = key
        self.allow_get = allow_get
        self.allow_put = allow_put

    def client(self):
        return httpx.Client(headers={"Authorization": "Bearer " + self.key,
                                     "Accept-Encoding": "identity"},
                            timeout=httpx.Timeout(120, connect=10),
                            follow_redirects=False, trust_env=False)

    def put(self, sandbox_id, path, data, mode=None):
        if not self.allow_put:
            raise TransferError("REST file write disabled by tool policy")
        url = rest_target(self.base, sandbox_id, path)
        try:
            with self.client() as c:
                params = {"path": path}
                if mode is not None:
                    params["mode"] = mode
                res = c.put(url, params=params, content=data,
                            headers={"Content-Type": "application/octet-stream"})
                if res.status_code != 200:
                    raise TransferError(f"sandboxd upload failed (HTTP {res.status_code})")
                if res.json()["data"]["size"] != len(data):
                    raise TransferError("sandboxd reported a different file size")
        except (httpx.HTTPError, KeyError, ValueError, TypeError):
            raise TransferError("sandboxd upload failed or returned invalid metadata") from None

    def get(self, sandbox_id, path, limit):
        if not self.allow_get:
            raise TransferError("REST file read disabled by tool policy")
        url = rest_target(self.base, sandbox_id, path)
        try:
            with self.client() as c, c.stream("GET", url, params={"path": path}) as res:
                if res.status_code != 200:
                    raise TransferError(f"sandboxd download failed (HTTP {res.status_code})")
                if res.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise TransferError("Unexpected sandboxd content encoding")
                length = check_length(res.headers, limit)
                data = read_bounded(res.iter_raw(chunk_size=65536), limit)
                if length is not None and len(data) != length:
                    raise TransferError("Incomplete sandboxd download")
                return data
        except httpx.HTTPError:
            raise TransferError("sandboxd download failed") from None


def env_limit(name, default):
    value = int(os.getenv(name, str(default)))
    if value <= 0:
        raise RuntimeError(f"{name} must be a positive integer")
    return value
