"""Acceptance-only observation at the retained Gateway's TLS terminator, before parsing and after serialization."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from threading import Lock
from urllib.parse import quote


def representations(text):
    raw = text.encode()
    forms = {raw, text.encode("utf-16le"), quote(text, safe="").encode(),
             json.dumps(text, ensure_ascii=True)[1:-1].encode(),
             json.dumps(text, ensure_ascii=False)[1:-1].encode()}
    # A marker can start inside a Base64-encoded object. Interior groups of
    # three bytes do not depend on the object's preceding or following bytes.
    for shift in range(3):
        length = (len(raw) - shift) // 3 * 3
        if length >= 9:
            part = raw[shift:shift+length]
            forms.update((base64.b64encode(part), base64.urlsafe_b64encode(part)))
    return forms


class Observation:
    def __init__(self, groups):
        self.groups = groups
        self.overlap = max(len(p) for forms in groups for p in forms)-1
        self.tail = b""
        self.count = 0
        self.hits = set()

    def feed(self, data):
        self.count += len(data)
        view = memoryview(data)
        for offset in range(0, len(view), 1024*1024):
            block = self.tail + view[offset:offset+1024*1024].tobytes()
            for i, forms in enumerate(self.groups):
                if i not in self.hits and any(p in block for p in forms):
                    self.hits.add(i)
            self.tail = block[-self.overlap:] if self.overlap else b""


class ObservedStream:
    def __init__(self, stream, observation):
        self.stream = stream
        self.observation = observation

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def read(self, *args):
        data = self.stream.read(*args)
        self.observation.feed(data)
        return data

    def readline(self, *args):
        data = self.stream.readline(*args)
        self.observation.feed(data)
        return data

    def write(self, data):
        count = self.stream.write(data)
        self.observation.feed(memoryview(data)[:count])
        return count


def observed_handler(base, markers, outfile, *, skip_control=True):
    if not isinstance(markers, list) or not markers or not all(isinstance(m,str) and m for m in markers):
        raise ValueError("supply a JSON list of nonempty synthetic markers")
    groups = [representations(m) for m in markers]
    ledger = {"markerSha256":[hashlib.sha256(m.encode()).hexdigest() for m in markers],
              "units":"HTTP request/response bytes including headers at the application handler",
              "requests":[]}
    mutex = Lock()
    outfile = Path(outfile)

    class Observed(base):
        def send_response(self, code, message=None):
            self.observed_status = int(code)
            return super().send_response(code, message)

        def handle_one_request(self):
            if skip_control and getattr(self.server, "control", False):
                return super().handle_one_request()
            self.observed_status = None
            incoming, outgoing = Observation(groups), Observation(groups)
            original_read, original_write = self.rfile, self.wfile
            self.rfile, self.wfile = ObservedStream(original_read,incoming), ObservedStream(original_write,outgoing)
            try:
                return super().handle_one_request()
            finally:
                self.rfile, self.wfile = original_read, original_write
                if incoming.count and getattr(self, "command", None):
                    # Keep only the application route. Query strings, marker values,
                    # headers, bodies and credential material never reach the receipt.
                    path = getattr(self, "path", "").partition("?")[0]
                    if (not re.fullmatch(r"/[A-Za-z0-9_./-]{0,255}", path)
                            or any(p in path.encode() for forms in groups for p in forms)):
                        path = "[redacted]"
                    row = dict(method=self.command, path=path, status=self.observed_status,
                               inBytes=incoming.count, outBytes=outgoing.count,
                               inHits=len(incoming.hits), outHits=len(outgoing.hits),
                               hits=len(incoming.hits | outgoing.hits))
                    with mutex:
                        ledger["requests"].append(row)
                        tmp = outfile.with_suffix(".tmp")
                        tmp.write_text(json.dumps(ledger,separators=(",",":")), encoding="utf8")
                        os.replace(tmp, outfile)
    return Observed


if __name__ == "__main__":
    sys.path.insert(0, "/chrome-files")
    import routes
    handler = observed_handler(routes.Handler, json.loads(os.environ["KG_FILE_MARKERS"]), "/tmp/file-wire.json")
    routes.serve(handler=handler)
