"""Acceptance-only responses for the two metadata-mismatch cases; mounted in the throwaway project."""
import json
import sys
from pathlib import Path

sys.path.insert(0,"/chrome-binding")
import handler


class ChangedPublicMetadata(handler.server.Application):
    def admin(self, op, body):
        result = super().admin(op,body)
        if op == "binding":
            result.update(json.loads(Path("/observation/mode.json").read_bytes()))
        return result


if __name__ == "__main__":
    with handler.server.fence.lease():
        handler.server.fence.check_source()
        handler.server.rt.serve(ChangedPublicMetadata,handler.Handler)
