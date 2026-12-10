"""Acceptance-only composition: control the management clock, never the OIDC or TLS checks."""
from pathlib import Path
import sys
sys.path.insert(0, "/mgmt")
from service import Management, serve

class FrozenManagement(Management):
    def now(self):
        clock = Path("/tmp/sp07-01-managed-clock")
        return int(clock.read_text()) if clock.is_file() else super().now()

    def admin(self, op, body):
        if op == "sp07-expire-confirmed-mfa":
            sessions = {p.confirmed_sid for p in self.pending.values() if p.confirmed_sid}
            assert len(sessions) == 1
            self.gateway.sessions[sessions.pop()].mfa_until = 0
            return {"expired": True}
        if op == "sp07-evidence-counts":
            return {"sessions": self.issued, "listResponses": self.deliveries}
        return super().admin(op, body)

serve(FrozenManagement)
