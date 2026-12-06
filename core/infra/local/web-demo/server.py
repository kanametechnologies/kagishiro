"""Loopback-only, single-owner web test vault. Stores ciphertext in a separate SQLite file."""
import argparse
import base64
import json
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "core/server/items"))
from store import ApiError, IDENTIFIER, ItemStore, Mutation, backup_status, initialize_items, lookup_receipt

WEB = ROOT / "clients/local-web"
SHARED = ROOT / "clients/shared"
ASSETS = {"/": WEB / "index.html", **{"/" + f: WEB / f for f in
          ("style.css", "app.js", "login.js", "endpoint.js")},
          "/keys.js": SHARED / "vault-editor/keys.js",
          "/base.js": SHARED / "first-enrollment-lab/vault.js",
          "/identity.js": SHARED / "local-transport/page.js",
          "/scrypt.js": SHARED / "browser-envelope-lab/vendor/scrypt.js"}
MIME = {".html": "text/html", ".css": "text/css", ".js": "text/javascript"}
TABLE = """CREATE TABLE IF NOT EXISTS vaults (
 result TEXT PRIMARY KEY, singleton INTEGER UNIQUE NOT NULL CHECK(singleton=1),
 header TEXT NOT NULL)"""


def binary(value, low, high):
    if not isinstance(value, str) or len(value) > 4 * high + 4:
        raise ApiError(400, "invalid-data")
    try:
        result = base64.b64decode(value, validate=True)
    except ValueError:
        raise ApiError(400, "invalid-data") from None
    if not low <= len(result) <= high:
        raise ApiError(400, "invalid-data")
    return result


def public_key(text):
    try:
        key = serialization.load_der_public_key(binary(text, 80, 120))
    except ValueError:
        raise ApiError(400, "invalid-key") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ApiError(400, "invalid-key")
    return key


class Vault:
    def __init__(self, database):
        database.parent.mkdir(parents=True, exist_ok=True)
        self.database = database
        with closing(self.connect()) as db:
            db.execute(TABLE)
            initialize_items(db)
        self.lock = threading.Lock()
        self.challenges = {}
        self.sessions = {}

    def connect(self):
        db = sqlite3.connect(self.database, isolation_level=None, timeout=5)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def header(self):
        with closing(self.connect()) as db:
            row = db.execute("SELECT header FROM vaults WHERE singleton=1").fetchone()
        return json.loads(row[0]) if row else None

    def create(self, h):
        if set(h) != {"vault", "salt", "iv", "wrapped", "publicKey"} or not isinstance(h["vault"], str) or not IDENTIFIER.fullmatch(h["vault"]):
            raise ApiError(400, "invalid-header")
        binary(h["salt"], 16, 16)
        binary(h["iv"], 12, 12)
        binary(h["wrapped"], 64, 2048)
        public_key(h["publicKey"])
        with closing(self.connect()) as db:
            try:
                db.execute("INSERT INTO vaults VALUES (?,1,?)", (h["vault"], json.dumps(h)))
            except sqlite3.IntegrityError:
                raise ApiError(409, "already-created") from None
        return {"created": True}

    def auth(self, path, data):
        header = self.header()
        if header is None:
            raise ApiError(409, "not-initialized")
        with self.lock:
            now = time.monotonic()
            self.challenges = {k: until for k, until in self.challenges.items() if until > now}
            self.sessions = {k: v for k, v in self.sessions.items() if v[0] > now}
            if path == "/api/challenge":
                if len(self.challenges) >= 128:
                    raise ApiError(429, "try-later")
                nonce = secrets.token_urlsafe(32)
                self.challenges[nonce] = now + 60
                return {"challenge": nonce}
            nonce = data.get("challenge")
            if not isinstance(nonce, str) or nonce not in self.challenges:
                raise ApiError(401, "login-failed")
            del self.challenges[nonce]
            signature = binary(data.get("signature"), 64, 64)
            parts = (int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            message = f"kagishiro-local-web-v1/{header['vault']}/{nonce}".encode()
            try:
                public_key(header["publicKey"]).verify(encode_dss_signature(*parts), message, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                raise ApiError(401, "login-failed") from None
            token = secrets.token_urlsafe(32)
            self.sessions[token] = (now + 3600, header["vault"])
            return {"session": token}

    def owner(self, token, logout=False):
        with self.lock:
            session = self.sessions.get(token)
            if not session or session[0] <= time.monotonic():
                raise ApiError(401, "locked")
            if logout:
                del self.sessions[token]
            return session[1]

    def items(self, vault, item, mutation=None):
        with closing(self.connect()) as db, db:
            if item is None:
                rows = db.execute("""SELECT id.item_id, id.version, id.ciphertext FROM item_versions id
                    JOIN (SELECT item_id, MAX(version) AS version FROM item_versions
                          WHERE vault_result=? GROUP BY item_id) latest USING(item_id,version)
                    WHERE id.vault_result=? ORDER BY id.rowid DESC""", (vault, vault))
                return {"items": [{"id": i, "version": v, "ciphertext": base64.b64encode(c).decode()}
                                  for i, v, c in rows]}
            db.execute("BEGIN IMMEDIATE")
            return ItemStore.write(db, vault, "local-web-owner", item, mutation)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_body(self, status, data, media="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", media + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        if self.headers.get_content_type() != "application/json":
            raise ApiError(415, "json-required")
        length = self.headers.get("Content-Length", "")
        if not length.isascii() or not length.isdecimal() or len(length) > 7 or int(length) > 360000:
            raise ApiError(413, "request-size")
        try:
            data = json.loads(self.rfile.read(int(length)))
        except (ValueError, RecursionError):
            raise ApiError(400, "invalid-json") from None
        if not isinstance(data, dict):
            raise ApiError(400, "invalid-json")
        return data

    def route(self):
        origin = self.server.web_origin
        if self.headers.get("Host") != urlsplit(origin).netloc:
            raise ApiError(403, "wrong-host")
        path = urlsplit(self.path).path
        if self.command == "GET" and path in ASSETS:
            f = ASSETS[path]
            self.send_body(200, f.read_bytes(), MIME[f.suffix])
            return
        method, app = self.command, self.server.vault
        if method != "GET" and self.headers.get("Origin") != origin:
            raise ApiError(403, "wrong-origin")
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            raise ApiError(403, "wrong-origin")
        if (method, path) == ("GET", "/api/vault"):
            result = {"header": app.header()}
        elif (method, path) == ("POST", "/api/vault"):
            result = app.create(self.body())
        elif method == "POST" and path in ("/api/login", "/api/challenge"):
            result = app.auth(path, self.body())
        else:
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            logout = (method, path) == ("POST", "/api/logout")
            vault = app.owner(token if scheme == "Bearer" else "", logout)
            if logout:
                result = {"locked": True}
            elif (method, path) == ("GET", "/api/items"):
                result = app.items(vault, None)
            elif method == "GET" and (match := re.fullmatch(r"/api/items/([A-Za-z0-9_-]{1,128})/backup", path)):
                with closing(app.connect()) as db:
                    db.execute("BEGIN")
                    result = backup_status(db, vault, vault, match[1])
            elif method == "GET" and (match := re.fullmatch(r"/api/items/([A-Za-z0-9_-]{1,128})/operations/([A-Za-z0-9_-]{1,128})", path)):
                with closing(app.connect()) as db:
                    result = lookup_receipt(db, vault, "local-web-owner", match[1], match[2])
            elif method == "PUT" and (match := re.fullmatch(r"/api/items/([A-Za-z0-9_-]{1,128})", path)):
                result = app.items(vault, match[1], Mutation.parse(self.body()))
            else:
                raise ApiError(404, "not-found")
        self.send_body(200, json.dumps(result).encode())

    def dispatch(self):
        try:
            self.route()
        except ApiError as err:
            self.send_body(err.status, json.dumps({"error": err.code}).encode())
        except sqlite3.OperationalError:
            self.send_body(503, b'{"error":"storage-unavailable"}')

    do_GET = do_POST = do_PUT = dispatch


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18765)
    parser.add_argument("--container", action="store_true")
    parser.add_argument("--database", type=Path, required=True)
    args = parser.parse_args()
    with ThreadingHTTPServer(("0.0.0.0" if args.container else "127.0.0.1", args.port), Handler) as server:
        server.web_origin = f"http://127.0.0.1:{server.server_port}"
        server.vault = Vault(args.database)
        print(server.web_origin, flush=True)
        server.serve_forever()
