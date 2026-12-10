"""Launch the original independent verifier with the acceptance-only byte observer."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/"persistent-restore"))
from native_reader import LocalVerifier, docker


class ObservedVerifier(LocalVerifier):
    def __init__(self, *args, wire_markers, **kwargs):
        super().__init__(*args, **kwargs)
        self.markers = wire_markers

    def verifier_runtime(self):
        return ["--tmpfs", "/tmp", "--mount", f"type=bind,source={HERE},target=/probe,readonly",
                "--env", "KG_FILE_MARKERS="+json.dumps(self.markers,ensure_ascii=True)], "/probe/verifier_http.py"

    def read_receipt(self, path):
        return json.loads(docker("exec", self.container, "/usr/bin/python3", "-Bc",
                                 "from pathlib import Path; import sys; print(Path(sys.argv[1]).read_text())", path))

    def wire_receipt(self):
        return self.read_receipt("/tmp/reader-wire.json")

    def signed_receipts(self):
        return self.read_receipt("/tmp/reader-completed.json")
