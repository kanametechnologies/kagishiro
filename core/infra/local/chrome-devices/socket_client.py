"""Send one installer operation over the backend-local control socket."""
import http.client
import socket
import sys

op, = sys.argv[1:]
if op not in ("first-authorize", "device-pair-trust"):
    raise SystemExit(2)
conn = http.client.HTTPConnection("localhost", timeout=10)
conn.sock = socket.socket(socket.AF_UNIX)
conn.sock.connect("/tmp/owner.sock")
conn.request("POST", "/"+op, sys.stdin.buffer.read(8193), {"Content-Type":"application/json"})
reply = conn.getresponse()
if reply.status != 200:
    raise SystemExit("installer request refused")
print(reply.read().decode())
