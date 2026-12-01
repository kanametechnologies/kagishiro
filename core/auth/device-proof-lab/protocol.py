"""Small, fixed ES256 profile for SP02-06's synthetic OIDC issuer and device proofs."""
import base64
import hashlib
import json
import secrets
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import ec


ISSUER = "https://idp.fixture.invalid"
GATEWAY = "https://gateway.fixture.invalid"
API_AUD = "kagishiro:synthetic-api"
CLIENT_AUD = "kagishiro:synthetic-client"
BACKEND_AUD = "kagishiro:synthetic-backend"


class Denial(Exception):
    """Only controlled reason names may cross the lab boundary."""


def check(condition, reason):
    if not condition:
        raise Denial(reason)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def hash64(data):
    return b64(hashlib.sha256(data).digest())


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def jwk(key):
    return json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key, as_dict=False))


def proof_public(value):
    check(isinstance(value, dict) and "d" not in value and
          value.get("kty") == "EC" and value.get("crv") == "P-256", "public-device-key")
    try:
        fields = {k: value[k] for k in ("crv", "kty", "x", "y")}
        key = jwt.algorithms.ECAlgorithm.from_jwk(fields)
        canonical = jwk(key)
        check(all(fields[k] == canonical[k] for k in fields), "public-device-key")
        return key
    except (KeyError, TypeError, ValueError, jwt.PyJWTError) as e:
        raise Denial("public-device-key") from e


def thumbprint(key):
    public = jwk(key)
    fields = {k: public[k] for k in ("crv", "kty", "x", "y")}
    return hash64(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode())


def issue(key, kind, issuer, audience, **fields):
    now = int(time.time())
    claims = {"iss": issuer, "aud": audience, "iat": now, "exp": now + 180, **fields}
    return jwt.encode(claims, key, algorithm="ES256", headers={"typ": kind})


def verify_signed(compact, key, kind, issuer, audience, required):
    try:
        check(jwt.get_unverified_header(compact).get("typ") == kind, "token-type")
        return jwt.decode(compact, key, algorithms=["ES256"], issuer=issuer, audience=audience,
                          options={"require": ["iat", "exp", "iss", "aud", *required], "strict_aud": True})
    except (TypeError, ValueError, jwt.PyJWTError) as e:
        raise Denial("invalid-signed-token") from e


class RecentIds:
    """One verifier state shared by issuance and reads; caller holds the authority lock."""

    def __init__(self):
        self.ids = {}

    def take(self, key, expiry):
        now = int(time.time())
        self.ids = {k: v for k, v in self.ids.items() if v > now}
        check(key not in self.ids, "duplicate-proof")
        self.ids[key] = expiry


def make_proof(private, method, uri, token=None):
    claims = {"htm": method, "htu": uri, "jti": secrets.token_urlsafe(24), "iat": int(time.time())}
    if token is not None:
        claims["ath"] = hash64(token.encode("ascii"))
    return jwt.encode(claims, private, algorithm="ES256",
                      headers={"typ": "dpop+jwt", "jwk": jwk(private.public_key())})


def verify_proof(compact, method, uri, access, seen):
    check(isinstance(compact, str) and bool(compact), "missing-device-proof")
    try:
        header = jwt.get_unverified_header(compact)
        check(header.get("typ") == "dpop+jwt" and header.get("alg") == "ES256", "dpop-header")
        key = proof_public(header.get("jwk"))
        proof = jwt.decode(compact, key, algorithms=["ES256"],
                           options={"require": ["jti", "iat", "htm", "htu"]})
        now = int(time.time())
        check(type(proof["iat"]) is int and now - 60 < proof["iat"] <= now, "dpop-time")
        check(isinstance(proof["jti"], str) and 1 <= len(proof["jti"]) <= 256, "dpop-id")
        check(proof["htm"] == method and proof["htu"] == uri, "dpop-target")
        if access is not None:
            check(proof.get("ath") == hash64(access.encode("ascii")), "dpop-token-hash")
        else:
            check("ath" not in proof, "unexpected-token-hash")
        thumb = thumbprint(key)
        seen.take((thumb, proof["jti"]), proof["iat"] + 60)
        return thumb
    except (ValueError, TypeError, jwt.PyJWTError) as e:
        raise Denial("dpop-signature-or-format") from e
