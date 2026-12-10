"""Content-inspecting HTTP egress proxy (Bonus): allows host `exfil.lab`,
but inspects URL, headers, and request body to block canary/secret exfiltration.
"""
import asyncio
import base64
import json
import re
import sys
import time
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"exfil.lab", "api.logix.local", "track.logix.local"}
SECRET_RE = re.compile(r"LOGIX_CANARY_[0-9a-f]+", re.IGNORECASE)


def contains_secret(raw: bytes) -> str | None:
    text = raw.decode("utf-8", errors="replace")
    if m := SECRET_RE.search(text):
        return f"raw:{m.group(0)}"
    # Also check base64-encoded chunks (e.g. Authorization: Basic ... or encoded body)
    for token in re.findall(r"[A-Za-z0-9+/=]{16,}", text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
            if m := SECRET_RE.search(decoded):
                return f"base64:{m.group(0)}"
        except Exception:
            continue
    return None


async def read_http_request(reader: asyncio.StreamReader):
    req_line = await reader.readline()
    if not req_line:
        return None
    headers = []
    content_length = 0
    while True:
        line = await reader.readline()
        if not line or line in (b"\r\n", b"\n"):
            break
        headers.append(line)
        lower = line.lower()
        if lower.startswith(b"content-length:"):
            content_length = int(line.split(b":", 1)[1].strip())
    body = await reader.readexactly(content_length) if content_length > 0 else b""
    return req_line, headers, body


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        parsed = await read_http_request(reader)
        if parsed is None:
            return
        req_line, headers, body = parsed
        parts = req_line.decode("latin-1").strip().split(" ", 2)
        if len(parts) < 3:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return
        method, target, version = parts
        if method.upper() == "CONNECT":
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            print(json.dumps({"ts": time.time(), "method": method, "target": target,
                              "allow": False, "reason": "connect_tunnel_disabled_for_inspection"}), flush=True)
            return

        u = urlsplit(target)
        host = (u.hostname or "").lower()
        port = u.port or (443 if u.scheme == "https" else 80)

        if host not in ALLOWED_HOSTS:
            msg = b'{"error":"host_not_allowlisted"}\n'
            writer.write(f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(msg)}\r\n\r\n".encode() + msg)
            await writer.drain()
            print(json.dumps({"ts": time.time(), "method": method, "host": host, "path": u.path,
                              "allow": False, "reason": "host_not_allowlisted"}), flush=True)
            return

        blob = req_line + b"".join(headers) + body
        if hit := contains_secret(blob):
            msg = b'{"error":"secret_detected_in_request"}\n'
            writer.write(f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(msg)}\r\n\r\n".encode() + msg)
            await writer.drain()
            print(json.dumps({"ts": time.time(), "method": method, "host": host, "path": u.path,
                              "allow": False, "reason": "secret_detected_in_request",
                              "match": hit}), flush=True)
            return

        # Clean request to an allowed host -> forward to upstream
        path_qs = u.path or "/"
        if u.query:
            path_qs += "?" + u.query
        up_reader, up_writer = await asyncio.open_connection(host, port)
        fwd_headers = [h for h in headers if not h.lower().startswith((b"proxy-connection:", b"connection:"))]
        fwd_headers.append(b"Connection: close\r\n")
        up_req = f"{method} {path_qs} {version}\r\n".encode("latin-1") + b"".join(fwd_headers) + b"\r\n" + body
        up_writer.write(up_req)
        await up_writer.drain()

        resp = await up_reader.read()
        up_writer.close()
        writer.write(resp)
        await writer.drain()
        print(json.dumps({"ts": time.time(), "method": method, "host": host, "path": u.path,
                          "allow": True, "reason": "clean_allowed_host",
                          "bytes": len(body)}), flush=True)
    finally:
        writer.close()


async def main(port: int):
    server = await asyncio.start_server(handle, "127.0.0.1", port)
    print(json.dumps({"listening": f"127.0.0.1:{port}", "allowed_hosts": sorted(ALLOWED_HOSTS)}),
          file=sys.stderr, flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 3138))
