"""Exercise the local ingress declaration from fresh directories and record E02/E03."""
import argparse
import hashlib
import http.client
import json
import platform
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import cryptography
import jwt

from local_ingress import AWS_LAB, DEVICE_LAB, HERE, ROOT, LocalIngress
from device_stack import request_json
from protocol import make_proof


def digest(data):
    return hashlib.sha256(data).hexdigest()


def envelope_hash(value):
    return digest(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())


def file_sha(path):
    return digest(path.read_bytes().replace(b"\r\n", b"\n"))


def sources():
    files = [HERE / "local_ingress.py", HERE / "verify.py", HERE / "stack.json",
             AWS_LAB / "plan.py", AWS_LAB / "templates.py", AWS_LAB / "parameters.json",
             ROOT / "docs/reports/sp02-05/plans.json", DEVICE_LAB / "device_stack.py",
             DEVICE_LAB / "protocol.py", DEVICE_LAB / "local_tls.py", DEVICE_LAB / "requirements.txt",
             ROOT / "docs/sprint-02-stories.md"]
    return {p.relative_to(ROOT).as_posix(): file_sha(p) for p in files}


def restricted_source(stack, client, operation):
    """Both source addresses belong to loopback; use the same legitimate session and device."""
    uri = urlsplit(stack.url)
    connection = http.client.HTTPSConnection(uri.hostname, uri.port, context=client.context,
                                            source_address=("127.0.0.2", 0), timeout=5)
    try:
        headers = {"Authorization": client.scheme + " " + client.token, "X-Lab-Run": operation}
        if client.mode == "A":
            headers["DPoP"] = make_proof(client.private, "GET", stack.url + "/item", client.token)
        connection.request("GET", "/item", headers=headers)
        reply = connection.getresponse()
        return reply.status, json.loads(reply.read())
    finally:
        connection.close()


def probe_closed(endpoint):
    try:
        connection = socket.create_connection((endpoint["host"], endpoint["port"]), timeout=8)
    except ConnectionRefusedError:
        return "connection-refused"
    with connection:
        raise AssertionError("listener still accepts connections")


def trial(directory, mode, envelope):
    notice_counts = {"sms": 0, "email": 0}

    def local_sinks(_operation, body):
        if body != {"test": "isolated-sinks"}:
            return 403, {"denied": "unknown-test"}
        for channel in notice_counts:
            notice_counts[channel] += 1
        return 200, {"observed": list(notice_counts)}

    observations = []
    expected_sha = envelope_hash(envelope)
    with LocalIngress(envelope, mode=mode, workdir=directory, recovery=local_sinks) as stack:
        manifest = json.loads((directory / "resolved-plan.json").read_bytes())
        assert stack.readback() == manifest
        assert manifest["routes"] == {"gateway": ["POST /token", "GET /item", "POST /recovery"],
                                      "backend": ["POST /deliver"]}
        assert all(e["host"] == "127.0.0.1" and e["minimumTls"] == "TLSv1_2"
                   for e in manifest["listeners"].values())
        assert len(set(e["port"] for e in manifest["listeners"].values())) == 2
        calibration = request_json(stack.url, stack.tls.anonymous, "POST", "/recovery",
                                   {"X-Lab-Run": "sink-control-" + mode}, {"test": "isolated-sinks"})
        assert calibration == (200, {"observed": ["sms", "email"]}) and list(notice_counts.values()) == [1, 1]
        alpha, beta = stack.client(mode).login("first-login"), stack.client(mode, "beta").login("second-login")
        issuance = [dict(e) for e in stack.trace if e["layer"] == "issuer"]
        assert len(issuance) == 2 and all(e["oidcMfa"] and e["candidate"] == mode for e in issuance)

        def observe(label, call, reason=None, layer=None):
            op = mode + "-" + label
            start, before = len(stack.trace), dict(notice_counts)
            prior_version = stack.version
            status, body = call(op)
            events = stack.trace[start:]
            assert events and all(e["op"] == op for e in events)
            deliveries = sum(e["decision"] == "ciphertext-delivered" for e in events)
            recipient = int(isinstance(body, dict) and "objects" in body)
            delta = {k: notice_counts[k] - before[k] for k in before}
            assert delta == {"sms": 0, "email": 0} and prior_version == stack.version
            assert envelope_hash(stack.envelope) == expected_sha
            record = {"case": label, "op": op, "status": status, "events": events,
                      "protectedDeliveries": deliveries, "recipientCount": recipient,
                      "notificationDelta": delta, "beforeVersion": prior_version, "afterVersion": stack.version}
            if reason is None:
                assert status == 200 and deliveries == recipient == 1 and envelope_hash(body) == expected_sha
                assert [e["layer"] for e in events] == ["tls", "gateway", "backend"]
                assert events[-1]["version"] == stack.version == 2 and events[-1]["objectId"] == "P3"
                record["receivedSha256"] = envelope_hash(body)
            else:
                assert status == 403 and body == {"denied": reason} and deliveries == recipient == 0
                assert events[-1]["layer"] == layer and events[-1]["decision"] == reason
                record.update(firstDenial=reason, firstDenyLayer=layer)
            observations.append(record)

        observe("valid", alpha.read)
        observe("outside-owner-cidr", lambda op: restricted_source(stack, alpha, op), "network-admission", "gateway")
        assert observations[-1]["events"][0]["peer"] == "127.0.0.2"

        def different_device(op):
            headers = {"X-Lab-Run": op, "Authorization": alpha.scheme + " " + alpha.token}
            if mode == "A":
                headers["DPoP"] = make_proof(beta.private, "GET", stack.url + "/item", alpha.token)
            return request_json(stack.url, beta.context, "GET", "/item", headers)

        observe("other-device", different_device, "session-device-binding", "gateway")
        observe("undeclared-route", lambda op: request_json(stack.url, alpha.context, "GET", "/nonconfigured",
                                                            {"X-Lab-Run": op}), "route-not-approved", "gateway")
        observe("backend-without-handoff", lambda op: request_json(stack.backend_url, stack.tls.anonymous,
                "POST", "/deliver", {"X-Lab-Run": op}, {}), "untrusted-gateway-handoff", "backend")
        observe("restored", alpha.read)
    return {"profile": "rest-waf", "mode": mode, "status": "locally-tested", "resolved": manifest,
            "issuer": issuance, "sinkCalibration": notice_counts, "observations": observations,
            "cleanup": {role: probe_closed(endpoint) for role, endpoint in manifest["listeners"].items()}}


def main():
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new file for E02/E03 observations")
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error("choose a new file")
    vector = ROOT / "docs/reports/sp02-01/run-01/vectors/A-L-daily.json"
    assert file_sha(vector) == "8db46f7fcfacdde14029609b269111e26bce3ca305627aaa06a4b5937185505d"
    envelope = json.loads(vector.read_bytes())
    started = datetime.now(timezone.utc).isoformat()
    version = sources()
    with tempfile.TemporaryDirectory(prefix="sp02-07-", dir=HERE) as root:
        matrix = [trial(Path(root) / mode, mode, envelope) for mode in ("A", "B")]
    matrix.extend({"profile": profile, "mode": mode, "status": "not-run",
                   "reason": "SP02-05 template only; local declaration has no adapter for this ingress"}
                  for profile in ("regional-http", "edge-http") for mode in ("A", "B"))
    assert version == sources(), "inputs changed during acceptance"
    evidence = {"story": "SP02-07", "startedUTC": started, "finishedUTC": datetime.now(timezone.utc).isoformat(),
                "platform": platform.platform(), "python": platform.python_version(), "ssl": ssl.OPENSSL_VERSION,
                "cryptography": cryptography.__version__, "pyjwt": jwt.__version__, "sourceSha256LF": version,
                "fixtureSha256LF": file_sha(vector), "expectedEnvelopeSha256": envelope_hash(envelope),
                "matrix": matrix, "verdict": {"AC01": "pass", "AC02": "pass"}}
    if args.output:
        with args.output.open("x", encoding="utf8", newline="\n") as target:
            json.dump(evidence, target, indent=2)
            target.write("\n")
    print(json.dumps({"verdict": evidence["verdict"], "localProfiles": 2, "templateOnly": 4}))


if __name__ == "__main__":
    main()
