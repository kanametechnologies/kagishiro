"""Run the bounded SP02-06 read-only fixture cases and write redacted observations."""
import argparse
import hashlib
import json
import platform
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

import cryptography
import jwt

from device_stack import DeviceStack, request_json
from profile_cases import verify_profiles
from protocol import API_AUD, BACKEND_AUD, GATEWAY, make_proof, new_key


LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[2]
VECTOR = ROOT / "docs/reports/sp02-01/run-01/vectors/A-L-daily.json"
PUBLISHED = "8db46f7fcfacdde14029609b269111e26bce3ca305627aaa06a4b5937185505d"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def object_digest(envelope):
    return digest(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode())


def run():
    data = VECTOR.read_bytes().replace(b"\r\n", b"\n")
    source_digest = digest(data)
    published = json.loads((VECTOR.parent.parent / "evidence.json").read_bytes())
    if source_digest != PUBLISHED or published["vectorDigests"][VECTOR.name] != PUBLISHED:
        raise ValueError("SP02-01 vector digest differs from its fixed receipt")
    vector = json.loads(data)
    expected = object_digest(vector)
    results = {
        "story": "SP02-06", "started": datetime.now(timezone.utc).isoformat(),
        "environment": {"os": platform.platform(), "python": platform.python_version(),
                        "pyjwt": jwt.__version__, "cryptography": cryptography.__version__, "tls": ssl.OPENSSL_VERSION},
        "fixture": {"name": VECTOR.name, "sourceSha256LF": source_digest,
                    "canonicalEnvelopeSha256": expected, "id": "P3", "revision": 2},
        "sourceSha256LF": {p.name: digest(p.read_bytes().replace(b"\r\n", b"\n"))
                           for p in sorted(LAB.glob("*.py"))},
        "cases": [],
    }
    assert vector["objects"]["record"]["id"] == "P3" and vector["objects"]["record"]["revision"] == 2
    with DeviceStack(vector) as stack:
        def observe(mode, label, reason, layer, perform):
            op = f"{mode}-{label}"
            before, first = object_digest(stack.envelope), len(stack.trace)
            status, body = perform(op)
            events = stack.trace[first:]
            assert all(e["op"] == op for e in events), op
            delivery_count = sum(e["decision"] == "ciphertext-delivered" for e in events)
            if reason is None:
                assert status == 200 and delivery_count == 1 and object_digest(body) == expected, op
                assert [e["layer"] for e in events] == ["tls", "gateway", "backend"], op
            else:
                assert status == 403 and body == {"denied": reason} and not delivery_count, op
                assert events[-1]["layer"] == layer and events[-1]["decision"] == reason, op
            actual = object_digest(stack.envelope)
            assert before == actual == expected and stack.version == 2
            results["cases"].append({"candidate": mode, "case": label, "status": status, "reason": reason,
                                     "firstDenyLayer": layer, "deliveries": delivery_count,
                                     "clientCiphertextReceipts": int("objects" in body),
                                     "revisionBefore": vector["objects"]["record"]["revision"],
                                     "revisionAfter": stack.envelope["objects"]["record"]["revision"],
                                     "snapshotUnchanged": before == actual,
                                     "returnedEnvelopeSHA256": object_digest(body) if status == 200 else None,
                                     "events": events})

        def resource(op, mode, token, proof_key=None, tls_context=None):
            headers = {"X-Lab-Run": op, "Authorization": ("DPoP " if mode == "A" else "Bearer ") + token}
            if proof_key is not None:
                headers["DPoP"] = make_proof(proof_key, "GET", stack.url + "/item", token)
            return request_json(stack.url, tls_context or stack.tls.anonymous, "GET", "/item", headers)

        for mode in ("A", "B"):
            alpha = stack.client(mode, "alpha").login(f"{mode}-login-alpha")
            beta = stack.client(mode, "beta").login(f"{mode}-login-beta")
            claims = stack.access_claims(alpha.token)
            assert claims["mode"] == mode and claims["aud"] == API_AUD
            assert claims["cnf"] == ({"jkt": alpha.device} if mode == "A" else {})
            session = stack.sessions[claims["sid"]]
            assert session.device == alpha.device and session.device != beta.device
            observe(mode, "approved-alpha", None, None, alpha.read)
            observe(mode, "approved-beta", None, None, beta.read)
            observe(mode, "wrong-device", "session-device-binding", "gateway",
                    lambda op: resource(op, mode, alpha.token, beta.private if mode == "A" else None, beta.context))
            observe(mode, "missing-proof", "missing-device-proof" if mode == "A" else "missing-mtls-peer",
                    "gateway", lambda op: resource(op, mode, alpha.token))
            for field, label in (("until", "expired-session"), ("mfa_until", "expired-mfa")):
                original = getattr(session, field)
                try:
                    setattr(session, field, int(time.time()))
                    observe(mode, label, label, "gateway", alpha.read)
                finally:
                    setattr(session, field, original)

            def untrusted(op):
                # Preserve all legitimate claims and vary only the issuer's signing key.
                known = stack.handoff(op, alpha.token, alpha.device)
                fields = jwt.decode(known, stack.gateway_key.public_key(), algorithms=["ES256"],
                                    audience=BACKEND_AUD, issuer=GATEWAY)
                foreign = jwt.encode(fields, new_key(), algorithm="ES256", headers={"typ": "handoff+jwt"})
                return request_json(stack.backend_url, stack.tls.anonymous, "POST", "/deliver",
                                    {"X-Lab-Run": op}, {"token": alpha.token, "handoff": foreign})

            observe(mode, "untrusted-handoff", "untrusted-gateway-handoff", "backend", untrusted)
            def delayed_handoff(op, field):
                att = stack.handoff(op, alpha.token, alpha.device)
                original = getattr(session, field)
                try:
                    setattr(session, field, int(time.time()))
                    return request_json(stack.backend_url, stack.tls.anonymous, "POST", "/deliver",
                                        {"X-Lab-Run": op}, {"token": alpha.token, "handoff": att})
                finally:
                    setattr(session, field, original)

            for field, label in (("until", "expired-session"), ("mfa_until", "expired-mfa")):
                observe(mode, "after-handoff-" + label, label, "backend",
                        lambda op, field=field: delayed_handoff(op, field))
            # Verify the backend can stop a permitted entry independently of the TLS gateway.
            stack.acl[stack.owner].remove(stack.object_key)
            try:
                observe(mode, "object-permission-removed", "object-not-authorized", "backend", alpha.read)
            finally:
                stack.acl[stack.owner].add(stack.object_key)
            stack.devices.remove(alpha.device)
            try:
                observe(mode, "device-inactive", "inactive-device", "gateway", alpha.read)
            finally:
                stack.devices.add(alpha.device)
            observe(mode, "restored-positive", None, None, alpha.read)
        results["issuance"] = [e for e in stack.trace if e["layer"] == "issuer"]
        results["tokenEndpointTLS"] = [e for e in stack.trace if "-login-" in e["op"] and e["layer"] == "tls"]
        assert len(results["issuance"]) == len(results["tokenEndpointTLS"]) == 4
        results["protocolChecks"] = verify_profiles(stack)
    results["finished"] = datetime.now(timezone.utc).isoformat()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Retain results in a new file in an existing directory")
    args = parser.parse_args()
    result = run()
    if args.output:
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(result, out, ensure_ascii=False, indent=2)
            out.write("\n")
    print(json.dumps({"cases": len(result["cases"]), "AC01": "pass", "AC02": "pass",
                      "delivered": sum(x["deliveries"] for x in result["cases"]),
                      "denied": sum(x["status"] == 403 for x in result["cases"])}))


if __name__ == "__main__":
    main()
