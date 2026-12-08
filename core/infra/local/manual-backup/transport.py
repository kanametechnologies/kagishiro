"""Send one request to the channel mounted in this role. Never log request bodies."""
import json
import socket
import sys

with socket.socket(socket.AF_UNIX) as stream:
    stream.settimeout(150)
    stream.connect("/channel/api.sock")
    stream.sendall(json.dumps(json.load(sys.stdin)).encode() + b"\n")
    with stream.makefile("rb") as reply:
        line = reply.readline(32768)
        if sys.argv[1:] == ["--drop-response"]:
            if not line:
                raise ValueError("server produced no reply to drop")
        else:
            print(line.decode().strip())
