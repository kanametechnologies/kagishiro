"""Positive and 100 MiB negative controls for the acceptance observer. Run in the offline Rancher image."""
import base64
from datetime import datetime, timezone
from hashlib import sha256
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import quote

from wire_probe import observed_handler

MIB = 1024*1024


def main():
    markers = ["kg-wire-control-header", "kg-檔名測點-4f09e21", "kg-known-response-f157"]
    packed = base64.b64encode(b"ab"+markers[1].encode()+b"c")
    known_response = markers[2].encode()
    block = bytes(MIB)

    class Control(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            large = self.path == "/large"
            remaining = int(self.headers["Content-Length"])
            while remaining:
                received = self.rfile.read(min(remaining, MIB if large else 3))
                if not received:
                    raise ValueError("incomplete control request")
                remaining -= len(received)
            self.send_response(200)
            self.send_header("Content-Length", str(100*MIB if large else len(known_response)))
            self.end_headers()
            if large:
                for _ in range(100):
                    self.wfile.write(block)
            else:
                self.wfile.write(known_response[:5])
                self.wfile.write(known_response[5:])

    with TemporaryDirectory() as base:
        path = Path(base)/"observed.json"
        observer = observed_handler(Control, markers, path)
        with HTTPServer(("127.0.0.1",0),observer) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                conn = http.client.HTTPConnection(*server.server_address, timeout=60)
                conn.request("POST","/positive?name="+quote(markers[1]),packed,{"X-Test":markers[0]})
                reply = conn.getresponse()
                assert reply.status == 200 and reply.read() == known_response
                conn.close()
                conn = http.client.HTTPConnection(*server.server_address, timeout=60)
                conn.request("POST","/large",(block for _ in range(100)),{"Content-Length":str(100*MIB)})
                reply = conn.getresponse()
                received = 0
                while data := reply.read(MIB):
                    assert data == block
                    received += len(data)
                assert reply.status == 200 and received == 100*MIB
                conn.close()
            finally:
                server.shutdown()
                thread.join()
        ledger = json.loads(path.read_bytes())
    positive, negative = ledger["requests"]
    assert positive["path"] == "/positive" and (positive["inHits"],positive["outHits"],positive["hits"]) == (2,1,3)
    assert negative["status"] == 200 and negative["hits"] == 0
    assert min(negative["inBytes"],negative["outBytes"]) > 100*MIB
    assert all(marker not in json.dumps(ledger,ensure_ascii=False) for marker in markers)
    ledger.update(scope="Observer control only; isolated Rancher loopback", measuredAt=datetime.now(timezone.utc).isoformat(),
                  observerSha256LF=sha256(Path(__file__).with_name("wire_probe.py").read_bytes().replace(b"\r\n",b"\n")).hexdigest())
    print(json.dumps(ledger,indent=2))


if __name__ == "__main__":
    main()
