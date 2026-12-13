"""Recheck the installed Windows entry, signed Chrome ZIP, and live Rancher binding together."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
from urllib.parse import urlsplit
import uuid
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def run(exe, home, *args):
    proc = subprocess.run([str(exe), "--home", str(home), *map(str, args)], timeout=240)
    response = read(home / "last-operation.json")
    if proc.returncode or not response["ok"] or response["action"] != args[0]:
        raise RuntimeError(f"{args[0]}: {response.get('reason', proc.returncode)}")
    return response


def recheck(bundle, trusted_pin, work, evidence):
    setup = bundle / "Kagishiro-0.1.0-preview.1-windows-x64-setup.exe"
    plugin = bundle / "Kagishiro-0.1.0-preview.1-chrome-offline.zip"
    descriptor = bundle / "release-manifest.json"
    pin = trusted_pin.read_text(encoding="ascii").strip()
    certificate = (bundle / "publisher.cer").read_bytes()
    if sha(certificate) != pin:
        raise ValueError("local issuer pin mismatch")
    x509.load_der_x509_certificate(certificate).public_key().verify(
        (bundle / "release-manifest.sig").read_bytes(), descriptor.read_bytes(), padding.PKCS1v15(), hashes.SHA256())
    signed = read(descriptor)
    for name, artifact in (("setup", setup), ("plugin", plugin)):
        if artifact.name != signed[name]["name"] or sha(artifact.read_bytes()) != signed[name]["sha256"]:
            raise ValueError("candidate artifact mismatch: " + name)
    work.mkdir(parents=True, exist_ok=False)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    installed = run(setup, work, "install", port)
    entry = work / setup.name
    try:
        assert sha(entry.read_bytes()) == signed["setup"]["sha256"]
        receipt = run(entry, work, "prepare-plugin", descriptor, plugin, pin)
        fixed = Path(receipt["directory"])
        pins = read(fixed / "deployment.json")
        origin = urlsplit(pins["origin"])
        assert origin.scheme == "https" and origin.hostname == "127.0.0.1" and origin.port == port
        assert receipt["archiveSha256"] == signed["plugin"]["sha256"]
        assert (receipt["deployment"], receipt["vault"]) == (installed["deployment"], installed["vault"])
        with ZipFile(plugin) as z:
            metadata = json.loads(z.read("metadata.json"))
            assets = {n.removeprefix("chromium/"): h for n, h in metadata["files"].items() if n.startswith("chromium/")}
        assert all(sha((fixed / n).read_bytes()) == h for n, h in assets.items())
        config = json.loads((work / "state/deployment.json").read_bytes())
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=config["caPem"])
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=10)
        try:
            connection.connect()
            leaf = sha(connection.sock.getpeercert(binary_form=True))
            connection.request("GET", "/.well-known/kagishiro-binding?check=" + str(uuid.uuid4()))
            result = connection.getresponse()
            public = json.loads(result.read())
            assert result.status == 200 and leaf == pins["leafSha256"]
            claim = {k: pins[k] for k in ("protocol", "origin", "deployment", "source", "vault", "caSha256")}
            assert public["commitment"] == sha(json.dumps(claim, sort_keys=True, separators=(",", ":")).encode("ascii"))
        finally:
            connection.close()
        result = {
            "utc": datetime.now(timezone.utc).isoformat(), "story": "WREL-01/02/03",
            "method": "owner entry executables, command-mode handlers, local initialized Windows/Rancher",
            "clicksOrOwnerWitness": False, "cleanWindowsOrHostOffline": False,
            "releaseManifestSha256": sha(descriptor.read_bytes()), "publisherCertificateSha256": pin,
            "setup": signed["setup"], "plugin": signed["plugin"], "project": installed["project"],
            "sourceRoles": sorted(installed["source"]), "backupRoles": sorted(installed["backup"]),
            "deployment": receipt["deployment"], "vault": receipt["vault"], "leafSha256": leaf,
            "signedChromeProgramFilesMatched": len(assets), "gatewayBinding": public,
        }
    finally:
        run(entry, work, "stop")
    result["stoppedOwnedStack"] = True
    with evidence.open("x", encoding="utf-8") as out:
        json.dump(result, out, ensure_ascii=False, indent=2)
        out.write("\n")
    print("Verified both artifacts, installed entry, immutable Chrome files and live TLS commitment.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "trusted_pin", "fresh_work", "new_evidence"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    recheck(*(p.resolve() for p in (args.bundle, args.trusted_pin, args.fresh_work, args.new_evidence)))
