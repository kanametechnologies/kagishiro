"""Acceptance-only private probe. Output file basenames and counts, never raw marker values."""
import json
from pathlib import Path
import sys

markers = {group: [s.encode() for s in values] for group, values in json.load(sys.stdin).items()}
files = {}
for path in sorted(Path(sys.argv[1]).iterdir()):
    if path.is_file():
        raw = path.read_bytes()
        files[path.name] = {group: sum(m in raw for m in values) for group, values in markers.items()}
print(json.dumps(files))
