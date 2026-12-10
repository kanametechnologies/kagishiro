"""Use the SP06-03A reader and current device authority with an SP06-01 CLI profile."""
import base64
from contextlib import ExitStack
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
ROOT = HERE.parents[3]
IMAGE = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"


def standard64(data):
    return base64.b64encode(data).decode("ascii")


def loopback(url):
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname != "127.0.0.1" or parts.username or parts.password:
        raise ValueError("expected a local reader authority")
    canonical = "http://127.0.0.1" + (f":{parts.port}" if parts.port else "")
    if canonical != url:
        raise ValueError("invalid local reader origin")
    return url


def docker(*args):
    proc = subprocess.run(["docker", "--context", "default", *args], capture_output=True, encoding="utf8",
                          timeout=75, check=True)
    return proc.stdout.strip()


def read_version(archive, pins, target, deployment, profile_path, password):
    """Return field and attachment digests only after the reader's final authorization check."""
    loopback(pins["authority"])
    loopback(pins["origin"])
    # Keep credentials in the trusted client process tree. Package only public modules on disk.
    spec = importlib.util.spec_from_file_location("disaster_reader_package", ROOT/"clients/disaster-restore/package.py")
    packager = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packager)
    with tempfile.TemporaryDirectory(prefix="kg-native-reader-") as tmp:
        directory = Path(tmp)
        packager.install(directory, {"format":"native", "authority":pins["authority"]})
        (directory/"package.json").write_text('{"type":"module"}', encoding="utf8")
        shutil.copyfile(HERE/"native-read.mjs", directory/"native-read.mjs")
        data = {"pins":pins, "target":target, "archive":str(Path(archive).resolve()),
                "deployment":deployment, "profile":str(Path(profile_path).resolve()), "password":password}
        result = subprocess.run(["node", "--no-warnings", str(directory/"native-read.mjs")],
                                input=json.dumps(data), capture_output=True, encoding="utf8", timeout=120)
    if result.returncode:
        reason = result.stderr.strip()
        raise ValueError(reason if re.fullmatch(r"[a-z-]{1,64}", reason) else "restore-verification-failed")
    return json.loads(result.stdout)


class LocalVerifier:
    """Serve the existing 03A verifier on a random loopback port against an independent live directory."""

    def __init__(self, workdir, project, registry_volume, device_spki_b64, source, vault, revision, valid_seconds=600,
                 *, extension_origin=None):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,60}", project):
            raise ValueError("invalid project label")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", registry_volume):
            raise ValueError("expected a named device-directory volume")
        self.workdir = Path(workdir).resolve()
        self.project, self.volume = project, registry_volume
        self.device_spki, self.scope = device_spki_b64, {"source": source, "vault": vault}
        self.revision, self.valid_seconds = revision, valid_seconds
        if extension_origin is not None and not re.fullmatch(r"chrome-extension://[a-p]{32}", extension_origin):
            raise ValueError("expected a single Chrome extension origin")
        self.origin = extension_origin or "http://127.0.0.1"
        self.cleanup = ExitStack()

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.cleanup.close()
            raise

    def verifier_runtime(self):
        """Additional Docker options and the HTTP entry point for this verifier."""
        return [], "/runtime/authority.py"

    def start(self):
        endpoint, = json.loads(docker("context", "inspect", "default"))
        if not endpoint["Endpoints"]["docker"]["Host"].startswith(("npipe://","unix://")) or (
                "Rancher Desktop" not in docker("info", "--format", "{{.OperatingSystem}}")):
            raise ValueError("local Rancher engine required")
        if docker("image", "inspect", IMAGE, "--format", "{{.Id}}") != IMAGE:
            raise ValueError("wrong local image")
        docker("volume", "inspect", self.volume)
        self.workdir.mkdir(parents=True, exist_ok=True)
        runtime = Path(self.cleanup.enter_context(tempfile.TemporaryDirectory(dir=self.workdir, prefix="verifier-")))
        identity, policy = runtime/"identity", runtime/"policy"
        identity.mkdir()
        policy.mkdir()
        public = serialization.load_der_public_key(base64.b64decode(self.device_spki, validate=True))
        if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
            raise ValueError("expected the original device P-256 public key")
        numbers = public.public_numbers()
        def coord(value):
            return base64.urlsafe_b64encode(value.to_bytes(32, "big")).decode().rstrip("=")
        jwk = {"crv":"P-256", "kty":"EC", "x":coord(numbers.x), "y":coord(numbers.y)}
        fingerprint = hashlib.sha256(json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()).digest()
        device = base64.urlsafe_b64encode(fingerprint).decode().rstrip("=")
        signer = ed25519.Ed25519PrivateKey.generate()
        with (identity/"signer").open("xb") as keyfile:
            os.chmod(keyfile.name, 0o600)
            keyfile.write(signer.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                               serialization.NoEncryption()))
        origin = self.origin
        config = {**self.scope, "directoryDevice":device, "ownerSpki":self.device_spki, "origin":origin}
        (identity/"scope.json").write_text(json.dumps(config), encoding="utf8")
        (policy/"current.json").write_text(json.dumps({**self.scope, "key":self.device_spki, "status":"active",
            "revision":self.revision, "validUntil":int((time.time()+self.valid_seconds)*1000)}), encoding="utf8")
        options = ["run", "--detach", "--pull=never", "--read-only", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--label", "kagishiro.reader-project="+self.project,
                   "--publish", "127.0.0.1::8046"]
        for src, dst in [(LOCAL/"disaster-reader","/base"),(HERE/"authority.py","/runtime/authority.py"),
                         (identity,"/identity"),(policy,"/authorization")]:
            options.extend(["--mount", f"type=bind,source={src},target={dst},readonly"])
        extra, entrypoint = self.verifier_runtime()
        cid = docker(*options, *extra, "--mount", f"type=volume,source={self.volume},target=/freshness,readonly",
                     IMAGE, "/usr/bin/python3", "-Bu", entrypoint)
        self.cleanup.callback(docker, "rm", "-f", cid)
        self.container, self.policy_path, self.device = cid, policy/"current.json", device
        host, port = docker("port", cid, "8046/tcp").rsplit(":", 1)
        if host != "127.0.0.1":
            raise ValueError("unexpected verifier binding")
        deadline = time.monotonic()+12
        while time.monotonic() < deadline:
            conn = http.client.HTTPConnection(host, int(port), timeout=1)
            try:
                conn.request("OPTIONS", "/")
                if conn.getresponse().status == 200:
                    return {"authority":f"http://{host}:{port}", "origin":origin,
                            "verifierPublic":standard64(signer.public_key().public_bytes(
                                serialization.Encoding.Raw, serialization.PublicFormat.Raw))}
            except OSError:
                pass
            finally:
                conn.close()
            time.sleep(.1)
        raise RuntimeError("disaster verifier did not become ready")

    def refresh(self):
        """Publish a new snapshot from the same independent directory and keep the pinned signer."""
        query = """import json,sqlite3,sys
db=sqlite3.connect('file:/freshness/devices.sqlite?mode=ro',uri=True)
db.execute('BEGIN')
if db.execute('SELECT live FROM authority_availability WHERE singleton=1').fetchone()!=(1,):
    raise ValueError('authorization-unknown')
revision,=db.execute('SELECT coalesce(max(seq),0) FROM events').fetchone()
state,=db.execute('SELECT state FROM devices WHERE id=?',(sys.argv[1],)).fetchone()
print(json.dumps(dict(revision=revision,status=state)))"""
        current = json.loads(docker("exec", self.container, "/usr/bin/python3", "-Bc", query, self.device))
        snapshot = {**self.scope, **current, "key":self.device_spki,
                    "validUntil":int((time.time()+self.valid_seconds)*1000)}
        pending = self.policy_path.with_suffix(".new")
        pending.write_text(json.dumps(snapshot), encoding="utf8")
        pending.replace(self.policy_path)
        return current

    def __exit__(self, *exc):
        self.cleanup.close()
