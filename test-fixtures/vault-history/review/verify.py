"""Compare a single snapshot to a separately authored answer key."""
import argparse
import hashlib
import json
from pathlib import Path


ANSWERS = json.loads(Path(__file__).with_name("answers.json").read_bytes())


def differences(expected, actual, path=""):
    if isinstance(expected, dict) and isinstance(actual, dict):
        found = []
        for name in sorted(expected.keys() | actual.keys()):
            child = f"{path}.{name}" if path else name
            if name not in expected or name not in actual:
                found.append(child)
            else:
                found.extend(differences(expected[name], actual[name], child))
        return found
    if type(expected) is not type(actual) or expected != actual:
        return [path]
    return []


def verify(directory, stage):
    expected = ANSWERS["stages"][stage]
    items = dict(ANSWERS["fixedItems"])
    for item_id, (version, password) in expected["live"].items():
        login = ANSWERS["logins"][item_id]
        items[item_id] = {
            "type": "login", "title": login["title"], "version": version,
            "fields": {"username": login["username"], "url": login["url"], "password": password},
        }
    expected_vault = dict(ANSWERS["fixed"], items=items, devices=expected["devices"], tombstones=expected["tombstones"])
    vault = json.loads((directory / "vault.json").read_bytes())
    actual_bytes = (directory / "attachment.bin").read_bytes()
    authority = json.loads((directory.parent / "contact-authority.json").read_bytes())
    projection = json.loads((directory / "p3.json").read_bytes())
    result = differences(expected_vault, vault)
    result.extend(differences(ANSWERS["authority"], authority, "independentContactAuthority"))
    if actual_bytes != bytes.fromhex(ANSWERS["attachmentHex"]):
        result.append("att-01.bytes")
    version, label = expected["live"]["P3"]
    expected_projection = {"itemId": "P3", "version": version, "fields": {"label": label}}
    result.extend(differences(expected_projection, projection, "view.P3"))
    expected_files = {"vault.json", "attachment.bin", "p3.json"}
    if {p.name for p in directory.iterdir()} != expected_files:
        result.append("snapshotFileInventory")
    return {
        "snapshot": directory.name, "expectedStage": stage, "passed": not result,
        "mismatches": result, "liveItemVersions": {k: v["version"] for k, v in sorted(vault["items"].items())},
        "tombstones": vault["tombstones"], "devices": vault["devices"], "pending": vault["requests"],
        "snapshotContact": vault["contactAtSnapshot"], "authorityBindings": authority["bindings"],
        "authorityCurrentVersion": authority["currentVersion"],
        "attachment": {"length": len(actual_bytes), "sha256": hashlib.sha256(actual_bytes).hexdigest()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("expected", choices=ANSWERS["stages"])
    args = parser.parse_args()
    try:
        result = verify(args.snapshot, args.expected)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"Verification input error: {error}\n")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
