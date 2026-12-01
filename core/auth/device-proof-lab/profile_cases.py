"""Fixed local conformance pairs for the small set of claims this lab relies on."""
import time
import jwt

from protocol import (CLIENT_AUD, ISSUER, Denial, RecentIds, issue, make_proof,
                      new_key, thumbprint, verify_proof)


def verify_profiles(stack):
    evidence = []

    def decision(label, expected, verify):
        try:
            verify()
            observed = "accepted"
        except Denial as denied:
            observed = str(denied)
        assert observed == expected, (label, observed, expected)
        evidence.append({"case": label, "expected": expected, "observed": observed})

    # A second locally generated signing key provides the sole difference in the signature case.
    wrong_signer = new_key()
    source = {"sub": stack.owner, "nonce": "single-fixture-login", "auth_time": int(time.time()),
              "amr": ["pwd", "mfa"]}
    cases = [
        ("valid", {}, "accepted"),
        ("issuer", {"issuer": "fixture-other"}, "invalid-signed-token"),
        ("audience", {"audience": "fixture-other"}, "invalid-signed-token"),
        ("type", {"kind": "at+jwt"}, "token-type"),
        ("signature", {"key": wrong_signer}, "invalid-signed-token"),
        ("nonce", {"nonce": "prior-fixture-login"}, "oidc-login"),
        ("subject", {"sub": "other-owner"}, "oidc-login"),
        ("mfa", {"amr": ["pwd"]}, "oidc-mfa"),
    ]
    for label, changes, expected in cases:
        opts = {"key": stack.idp_key, "kind": "JWT", "issuer": ISSUER, "audience": CLIENT_AUD,
                **source, **changes}
        encoded = issue(**opts)
        decision("id-token-" + label, expected, lambda: stack.login_claims(encoded, source["nonce"]))

    private = new_key()
    url = stack.url + "/item"
    token = "synthetic-access-input"
    good = make_proof(private, "GET", url, token)
    header = jwt.get_unverified_header(good)
    good_claims = jwt.decode(good, private.public_key(), algorithms=["ES256"])
    proof_cases = [
        ("valid", {}, "accepted"),
        ("method", {"htm": "POST"}, "dpop-target"),
        ("uri", {"htu": url + "-other"}, "dpop-target"),
        ("token-hash", {"ath": "synthetic-other-hash"}, "dpop-token-hash"),
        ("freshness", {"iat": int(time.time()) - 60}, "dpop-time"),
    ]
    for label, change, expected in proof_cases:
        encoded = jwt.encode({**good_claims, **change}, private, algorithm="ES256", headers=header)
        decision("dpop-" + label, expected, lambda: verify_proof(encoded, "GET", url, token, RecentIds()))
    seen = RecentIds()
    assert verify_proof(good, "GET", url, token, seen) == thumbprint(private.public_key())
    decision("dpop-duplicate-id", "duplicate-proof", lambda: verify_proof(good, "GET", url, token, seen))
    foreign = jwt.encode(good_claims, wrong_signer, algorithm="ES256", headers=header)
    decision("dpop-signature", "dpop-signature-or-format", lambda: verify_proof(foreign, "GET", url, token, seen))
    wrong_type = jwt.encode(good_claims, private, algorithm="ES256", headers={**header, "typ": "JWT"})
    decision("dpop-type", "dpop-header", lambda: verify_proof(wrong_type, "GET", url, token, seen))
    return evidence
