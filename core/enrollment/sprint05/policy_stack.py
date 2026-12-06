"""Compose the enrolled devices' policy and transaction ordering in the local integration stack."""
import sys

# Compose mounts the existing story modules read-only under these paths.
sys.path[:0] = ["/", "/daily"]
from daily import controls_service
from inflight import acceptance as inflight
from directory import Refused
from protocol import Denial, check

rt = inflight.rt


class Application(controls_service.Application, inflight.Controlled):
    # The Owner must review and submit the real Portal form while all four
    # real browser operations are paused immediately before their effect.
    barrier_timeout = 90

    def admin(self, op, body):
        if op == "integration-clock-live":
            self.clock_override = False
            self.test_boots.clear()
            return {"authorityClock":"live"}
        check(op not in ("daily-provision", "policy-fixture", "flow-revoke") and
              not (op == "daily-config" and "mode" in body), "use-enrolled-device-controls")
        return super().admin(op, body)

    def policy(self, route, caller, sid, body):
        # The policy routes validate the sender even when its daily permission
        # expired (to allow tightening). Revocation still gates every operation.
        try:
            with self.directory.guard(caller.thumb, "device-policy"):
                return super().policy(route, caller, sid, body)
        except Refused as error:
            raise Denial(str(error)) from None


class Handler(controls_service.Handler, inflight.Handler):
    do_GET = do_POST = do_PUT = controls_service.Handler.dispatch
