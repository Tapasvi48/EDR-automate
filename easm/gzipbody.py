"""Accept gzip-compressed request bodies from remote scanners (`Content-Encoding: gzip`).

A scan's result (hosts, ports, findings, command artifacts, screenshots) is mostly JSON text and shrinks 5-10x when
compressed, which matters for a scanner on a laptop that reaches the console over a VPN. Only the scanner endpoints
(/api/easm/nodes/...) accept it, and the decompressed size is capped so a small compressed body cannot expand into
gigabytes of memory.
"""
from __future__ import annotations

import os
import zlib

PREFIX = "/api/easm/nodes/"
MAX_COMPRESSED = int(float(os.environ.get("EASM_NODE_MAX_UPLOAD_MB") or 256) * 1024 * 1024)
MAX_EXPANDED = int(float(os.environ.get("EASM_NODE_MAX_EXPANDED_MB") or 1024) * 1024 * 1024)


class TooLarge(Exception):
    pass


def gunzip(data, limit=MAX_EXPANDED):
    """Decompress gzip `data`, refusing output larger than `limit` bytes."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, limit + 1)
    if len(out) > limit or d.unconsumed_tail:
        raise TooLarge(f"the decompressed body is larger than {limit // (1024 * 1024)} MB")
    out += d.flush()
    if len(out) > limit:
        raise TooLarge(f"the decompressed body is larger than {limit // (1024 * 1024)} MB")
    return out


async def _reply(send, status, text):
    body = ('{"detail": "%s"}' % text.replace('"', "'")).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class GzipRequestBody:
    """ASGI middleware: inflate a gzip request body for the scanner endpoints before the app reads it."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not str(scope.get("path") or "").startswith(PREFIX):
            return await self.app(scope, receive, send)
        headers = list(scope.get("headers") or [])
        enc = next((v for k, v in headers if k.lower() == b"content-encoding"), b"").strip().lower()
        if enc != b"gzip":
            return await self.app(scope, receive, send)
        chunks, size = [], 0
        while True:
            msg = await receive()
            if msg.get("type") == "http.disconnect":
                return
            chunk = msg.get("body") or b""
            size += len(chunk)
            if size > MAX_COMPRESSED:
                return await _reply(send, 413, "upload too large")
            chunks.append(chunk)
            if not msg.get("more_body"):
                break
        try:
            body = gunzip(b"".join(chunks))
        except TooLarge as exc:
            return await _reply(send, 413, str(exc))
        except zlib.error:
            return await _reply(send, 400, "the body is not valid gzip")
        new_headers = [(k, v) for k, v in headers if k.lower() not in (b"content-encoding", b"content-length")]
        new_headers.append((b"content-length", str(len(body)).encode()))
        sent = {"done": False}

        async def replay():
            if not sent["done"]:
                sent["done"] = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()
        return await self.app(dict(scope, headers=new_headers), replay, send)
