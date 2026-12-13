"""Exercise release fixtures or a frozen local EXE/ZIP pair without executing altered EXEs."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from issuer import EXE, PROTOCOL, ROOT, VERSION, ZIP, encoded, sha, sign, source_lock


def compile_driver(owner):
    root = Path(__file__).resolve().parent
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    subprocess.run([str(csc), "/nologo", "/codepage:65001", "/platform:x64", "/target:exe",
                    "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll",
                    "/r:" + str(owner / "Kagishiro-Verify.exe"), "/out:" + str(owner / "Acceptance.exe"),
                    str(root / "Acceptance.cs")], check=True)


def run_driver(command, expected_code):
    result = subprocess.run([str(i) for i in command], capture_output=True, check=False, timeout=120)
    if result.returncode != expected_code:
        raise RuntimeError(f"{Path(command[0]).name} {command[1]}: exit {result.returncode}, "
                           + result.stdout.decode(errors="replace")[-400:])
    return result.stdout.decode(errors="replace").strip()


def mutate_last_byte(path):
    with path.open("r+b") as out:
        out.seek(-1, 2)
        value = out.read(1)[0]
        out.seek(-1, 2)
        out.write(bytes([value ^ 1]))


def run(owner, bundle, output, fixture=False, installer=False, gui=False):
    output.mkdir(parents=True, exist_ok=False)
    compile_driver(owner)
    harness = owner / "Acceptance.exe"
    pin = owner / "trusted-pin.txt"
    with tempfile.TemporaryDirectory(prefix="wrel03-", dir=ROOT / ".trial") as tmp:
        workspace = Path(tmp)
        if fixture:
            bundle = workspace / "fixture"
            bundle.mkdir()
            # A real, inert local GUI executable stands in for the unknown installer in this round.
            shutil.copyfile(owner / "Kagishiro-Verify.exe", bundle / EXE)
            with zipfile.ZipFile(bundle / ZIP, "w") as z:
                z.writestr("metadata.json", encoded({"version": VERSION, "protocol": PROTOCOL}))
                z.writestr("hello.txt", b"local acceptance fixture")
            lock = workspace / "source-lock.json"
            source_lock(lock)
            sign(owner, bundle, lock)
        groups = [
            ("valid", None), ("altered-exe", EXE), ("altered-plugin", ZIP),
            ("invalid-signature", "release-manifest.sig"), ("signed-incompatible-plugin", "incompatible"),
            ("unapproved-signer", "pin")]
        results = []
        for name, changed in groups:
            folder = workspace / name
            folder.mkdir()
            for filename in (EXE, ZIP, "release-manifest.json", "release-manifest.sig", "publisher.cer"):
                if changed == "incompatible" and filename not in (EXE, ZIP):
                    continue
                source = bundle / filename
                shutil.copyfile(source, folder / filename)
            test_pin = pin
            if changed == "pin":
                test_pin = workspace / "wrong-pin.txt"
                test_pin.write_text("f" * 64, encoding="ascii")
            elif changed == "incompatible":
                scratch = workspace / "new.zip"
                with zipfile.ZipFile(folder / ZIP) as src, zipfile.ZipFile(scratch, "w", zipfile.ZIP_DEFLATED) as dst:
                    for entry in src.infolist():
                        data = src.read(entry)
                        if entry.filename == "metadata.json":
                            meta = json.loads(data)
                            meta["protocol"] = "kagishiro-incompatible"
                            data = encoded(meta)
                        dst.writestr(entry, data)
                scratch.replace(folder / ZIP)
                # Here the correctly signed manifest deliberately covers an incompatible plugin.
                staged_lock = workspace / "negative-source-lock.json"
                staged_lock.write_bytes(encoded({"baseCommit": json.loads((bundle / "release-manifest.json").read_bytes())["commit"],
                                                 "case": "signed-incompatible-test-fixture"}))
                sign(owner, folder, staged_lock)
            elif changed:
                mutate_last_byte(folder / changed)
            code = 0 if changed is None else 1
            reject = {"altered-exe": "SETUP_DIGEST_MISMATCH", "altered-plugin": "PLUGIN_DIGEST_MISMATCH",
                      "invalid-signature": "MANIFEST_SIGNATURE_INVALID", "signed-incompatible-plugin": "PLUGIN_INCOMPATIBLE",
                      "unapproved-signer": "SIGNER_PIN_MISMATCH"}.get(name, "ACCEPTED")
            verify = run_driver([harness, "verify", folder, test_pin], code)
            assert verify == reject, (name, verify)
            staged = workspace / ("stage-" + name)
            gated = run_driver([harness, "stage", folder, test_pin, staged], code)
            staged_count = len(list(staged.glob("*")))
            assert gated == reject and staged_count == (0 if code else 1)
            entry = {"case": name, "result": verify, "stageResult": gated, "copiedZipCount": staged_count,
                     "setupSHA256": sha(folder / EXE), "pluginSHA256": sha(folder / ZIP),
                     "manifestSHA256": sha(folder / "release-manifest.json"),
                     "signatureSHA256": sha(folder / "release-manifest.sig")}
            if gui and name in ("valid", "altered-exe"):
                screenshot = output / (name + "-window.png")
                entry["formsClickResult"] = run_driver([harness, "gui", folder, test_pin, screenshot], code)
                assert entry["formsClickResult"] == ("GUI_ACCEPTED" if not code else reject)
            if installer and name in ("altered-plugin", "invalid-signature", "signed-incompatible-plugin"):
                # Always run the untouched, independently authenticated original EXE after the positive case.
                home = workspace / ("install-home-" + name)
                home.mkdir()
                rc = subprocess.run([str(bundle / EXE), "--home", str(home), "verify-plugin",
                                     str(folder / "release-manifest.json"), str(folder / ZIP),
                                     test_pin.read_text().strip()], timeout=120, capture_output=True)
                receipt = json.loads((home / "last-operation.json").read_text(encoding="utf-8-sig"))
                assert rc.returncode == 1 and reject in json.dumps(receipt), (name, rc.returncode, receipt)
                observed_files = sorted(p.relative_to(home).as_posix() for p in home.rglob("*") if p.is_file())
                assert not any(p.lower().endswith((".zip", ".wasm", ".js", "manifest.json")) for p in observed_files)
                entry["installer"] = {"exit": rc.returncode, "receiptReason": reject, "filesInNewHome": observed_files}
            results.append(entry)
        receipt = {"scope": "synthetic PE/ZIP" if fixture else "packaged preview pair",
                   "trustedPin": pin.read_text().strip(), "verifierSHA256": sha(owner / "Kagishiro-Verify.exe"),
                   "manifest": json.loads((bundle / "release-manifest.json").read_bytes()), "cases": results}
        (output / "cases.json").write_bytes(encoded(receipt))
        for name in ("release-manifest.json", "release-manifest.sig", "publisher.cer"):
            shutil.copyfile(bundle / name, output / name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("owner", "bundle", "output"):
        parser.add_argument(field, type=lambda p: Path(p).resolve())
    for flag in ("fixture", "installer", "gui"):
        parser.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    run(**vars(args))
