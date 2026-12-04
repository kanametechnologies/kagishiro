"""Expose the backend's public TLS socket only. The management socket is never mounted."""
import asyncio
import http.client
import ssl
import sys
from pathlib import Path


async def pump(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def relay(client, downstream):
    upstream = None
    try:
        service, upstream = await asyncio.open_unix_connection("/edge/https.sock")
        await asyncio.wait_for(asyncio.gather(pump(client, upstream), pump(service, downstream)), 30)
    except (OSError, TimeoutError, ConnectionError):
        pass
    finally:
        downstream.close()
        if upstream:
            upstream.close()


async def main():
    async with await asyncio.start_server(relay, "0.0.0.0", 8443) as server:
        await server.serve_forever()


if __name__ == "__main__":
    if sys.argv[1:] == ["health"]:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.load_verify_locations(cadata=Path("/edge/ca.pem").read_text())
        client = http.client.HTTPSConnection("127.0.0.1", 8443, context=tls, timeout=3)
        client.request("GET", "/health")
        response = client.getresponse()
        sys.exit(0 if response.status == 200 and response.read() == b'{"ready":true}' else 1)
    asyncio.run(main())
