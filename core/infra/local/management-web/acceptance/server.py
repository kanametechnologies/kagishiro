"""Acceptance-only: advance only the management clock and observe the real decoded HTTPS stream."""
import json
from pathlib import Path
import sys
sys.path.insert(0,"/management-ui")
from server_ui import Application, Handler, management
sys.path.insert(0,"/wire-probe")
from wire_probe import observed_handler


class Measured(Application):
    def current(self, db, handle, tab):
        row=self.admin_sessions.get(management.hashed(handle))
        # Correlate the requested exact boundary with the authority clock without recording any credential.
        if Path("/tmp/sp07-management-epoch").exists():
            print(json.dumps({"case":"management-boundary","knownSession":bool(row),
                "remainingSeconds":row[0]-self.now() if row else None,
                "sameTab":bool(row and row[1]==management.hashed(tab))}),flush=True)
        return super().current(db,handle,tab)

    def now(self):
        clock=Path("/tmp/sp07-management-epoch")
        self.last_clock_read = int(clock.read_text()) if clock.is_file() else super().now()
        return self.last_clock_read

    def confirm_operation(self, db, action, body, headers):
        clock=Path("/tmp/sp07-expire-at-confirm")
        if action=="confirm" and clock.exists():
            clock.unlink()
            pending=self.pending[body["request"]]
            Path("/tmp/sp07-management-epoch").write_text(str(pending.until))
            Path("/tmp/sp07-challenge-seconds").write_text(str(pending.until-pending.issued_for_test))
        if action=="challenge":
            result=super().confirm_operation(db,action,body,headers)
            self.pending[body["request"]].issued_for_test=self.last_clock_read
            return result
        return super().confirm_operation(db,action,body,headers)

    def claim(self, *args):
        receipt,cookie=super().claim(*args)
        Path("/tmp/sp07-session-expiry").write_text(str(receipt["expires"]))
        timing=Path("/tmp/sp07-challenge-seconds")
        if timing.exists():
            Path("/tmp/sp07-durations").write_text(json.dumps(dict(challenge=int(timing.read_text()),
                session=receipt["expires"]-receipt["issued"])))
        return receipt,cookie


handler=observed_handler(Handler,json.loads(Path("/observation-markers.json").read_bytes()),"/tmp/sp07-wire.json")
management.serve(Measured,handler)
