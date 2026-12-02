"""Local test Owner. The recovery client and notification authority use separate Go processes."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core/infra/local/ingress-lab"))
from local_ingress import LocalIngress
from device_stack import request_json


class Wire:
    def __init__(self, exe, role, lifecycle):
        self.process = subprocess.Popen([exe, "-test.run=^TestIntegrationWire$"],
            cwd=ROOT / "core/recovery/proof-lab", env={**os.environ, "KAGISHIRO_TEST_WIRE_ROLE": role},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf8")
        lifecycle.callback(self.close)

    def call(self, command):
        self.process.stdin.write(json.dumps(command) + "\n")
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def get(self, command):
        reply = self.call(command)
        if not reply["accepted"]:
            raise ValueError(reply["reason"])
        return reply["value"]

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        finally:
            self.process.stdout.close()


class Baseline:
    def __init__(self, lifecycle, envelope, exe):
        self.owner = Wire(exe, "authority", lifecycle)
        self.device = Wire(exe, "client", lifecycle)
        public = self.owner.get({"op":"public"})
        req = self.device.get({"op":"registration-start", "public":public})
        challenge = self.owner.get({"op":"register", "registration":req})
        registration = self.device.get({"op":"registration-finish", "registration":challenge})
        self.owner.get({"op":"install", "registration":registration})
        scratch = lifecycle.enter_context(tempfile.TemporaryDirectory(prefix="sp02-stack-"))
        self.stack = lifecycle.enter_context(LocalIngress(envelope, workdir=Path(scratch)/"ingress", recovery=self.route))
        self.stack.devices.clear()

    def route(self, operation, body):
        if body.get("op") not in {"begin","finish","confirm","continue"}:
            return 403, {"denied":"unknown-recovery-operation"}
        reply = self.owner.call(body)
        self.stack.log(operation, "verifier", body["op"] if reply["accepted"] else reply["reason"])
        return (200, reply["value"]) if reply["accepted"] else (403, {"denied":reply["reason"]})

    def flow(self, operation, wrong=False):
        def post(body):
            return request_json(self.stack.url, self.stack.tls.anonymous, "POST", "/recovery",
                                {"X-Lab-Run":operation, "Content-Type":"application/json"}, body)
        before = self.owner.get({"op":"observe"})
        hello = self.device.get({"op":"start", "wrong":wrong})
        status, challenge = post({"op":"begin","hello":hello})
        reason, partial, tx_request = None, None, None
        if status == 200:
            tx = challenge["transaction"]
            tx_request = tx["request"]
            answer = self.device.call({"op":"answer","challenge":challenge})
            if answer["accepted"]:
                status, verified = post({"op":"finish","response":answer["value"]})
                if status != 200 or verified != tx:
                    raise RuntimeError("verifier did not complete this recovery transaction")
                for channel in ("sms","email"):
                    code = self.owner.get({"op":"recipient","channel":channel,"tx":tx})
                    status, confirmed = post({"op":"confirm","channel":channel,"code":code,"tx":tx})
                    if status != 200 or confirmed is not True:
                        raise RuntimeError("controlled recipient failed to confirm")
                    if channel == "sms":
                        partial, denial = post({"op":"continue","tx":tx})
                        assert partial == 403 and denial["denied"] == "both-channels-required"
                status, continued = post({"op":"continue","tx":tx})
                assert status == 200 and continued is True
            else:
                reason = answer["reason"]
                status = 403
        else:
            reason = challenge.get("denied")
        after = self.owner.get({"op":"observe"})
        # The clean recovery client still has no token. Observe the actual normal route.
        probe, denied = request_json(self.stack.url, self.stack.tls.anonymous, "GET", "/item",
                                     {"X-Lab-Run":operation+"-read"})
        assert probe == 403 and "denied" in denied
        return {"status":status, "reason":reason, "before":before, "after":after, "sameRequest":tx_request,
                "singleChannelContinue":partial, "cleanDeviceReadStatus":probe, "cleanDeviceReadDenial":denied["denied"],
                "registeredDevices":len(self.stack.devices), "version":self.stack.version}


def main():
    with ExitStack() as lifecycle:
        lab = None
        for line in sys.stdin:
            msg = json.loads(line)
            op = msg["op"]
            try:
                if op == "setup" and lab is None:
                    lab = Baseline(lifecycle, msg["envelope"], sys.argv[1])
                    value = {"gateway":lab.stack.url, "caPem":lab.stack.ca_pem, "config":lab.stack.readback()}
                elif op == "grant":
                    value = lab.stack.grant_browser(msg["key"])
                elif op == "admission":
                    lab.stack.set_admission(msg["allowed"])
                    value = lab.stack.readback()["networkOpen"]
                elif op == "flow":
                    value = lab.flow(msg["operation"], msg.get("wrong",False))
                elif op == "audit":
                    value = {"events":list(lab.stack.trace),"version":lab.stack.version,
                             "registeredDevices":len(lab.stack.devices),"counts":lab.owner.get({"op":"observe"})}
                elif op == "stop":
                    print(json.dumps({"ok":True,"value":True}), flush=True)
                    break
                else:
                    raise ValueError("unknown control operation")
                print(json.dumps({"ok":True,"value":value}), flush=True)
            except Exception as exc:
                print(json.dumps({"ok":False,"error":type(exc).__name__+": "+str(exc)}), flush=True)


if __name__ == "__main__":
    main()
