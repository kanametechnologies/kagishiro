"""Preview a lossy target mapping and publish one plaintext CSV at the Owner client."""
import argparse
import csv
import getpass
import io
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vault-export"))
from export import Client, Export, digest, profile_file, require, wire
from local_output import write_confirmed


LOGIN = {"title": "Title", "site": "URL", "username": "Username", "password": "Password", "notes": "Notes"}
CARD = {"title": "Title", "holder": "Cardholder", "number": "Card Number", "expiry": "Expiry",
        "securityCode": "Verification Number", "notes": "Notes"}
TARGETS = {
    "1password": {
        "columns": ["Title", "URL", "Username", "Password", "Notes", "Cardholder", "Card Number", "Expiry", "Verification Number"],
        "types": {"login": LOGIN, "payment-card": CARD, "secure-note": {"title": "Title", "text": "Notes"}},
    },
    "apple-passwords": {
        "columns": ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"],
        "types": {"login": LOGIN},
    },
}


def skip_reason(record, target):
    kind, fields = record["type"], record["fields"]
    if kind not in TARGETS[target]["types"]:
        return "unsupported-item-type"
    if kind == "login":
        try:
            website = urlsplit(fields.get("site", ""))
            web = website.scheme in ("https", "http") and bool(website.hostname)
        except ValueError:
            web = False
        if not web:
            return "no-associated-web-url"
        if not fields.get("password") or (target == "1password" and not fields.get("username")):
            return "missing-login-field"
    if kind == "payment-card" and not (fields.get("number") and fields.get("expiry")):
        return "missing-card-number-or-expiry"
    if kind == "secure-note" and not fields.get("title"):
        return "missing-note-title"
    return None


def project(records, target, *, render=False):
    """Describe each loss. Only construct plaintext CSV bytes when the Owner has confirmed."""
    spec = TARGETS[target]
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, spec["columns"], lineterminator="\r\n", quoting=csv.QUOTE_ALL)
    if render:
        writer.writeheader()
    mapping = []
    row_number = 1
    for record in records:
        reason = skip_reason(record, target)
        mapped = {}
        if not reason:
            labels = spec["types"][record["type"]]
            mapped = {key: labels[key] for key in record["fields"] if key in labels}
            if render:
                writer.writerow({column: record["fields"][key] for key, column in mapped.items()})
            row_number += 1
        mapping.append({
            "id": record["id"], "version": record["version"], "type": record["type"],
            "csvRecord": None if reason else row_number, "skipReason": reason, "mapped": mapped,
            "omittedFields": sorted(record["fields"].keys() - mapped.keys()), "omittedCustom": sorted(record["custom"]),
            "omittedAttachments": [{"name": ref["name"], "slot": ref["slot"], "bytes": ref["length"]}
                                    for ref in record.get("attachments", [])],
        })
    return mapping, output.getvalue().encode("utf-8")


class CsvExport(Export):
    def __init__(self, device, output, target, *, ttl=180):
        super().__init__(device, output, ttl=ttl)
        require(target in TARGETS, "unknown-import-target")
        require(os.name == "nt" and self.output.suffix.lower() == ".csv" and ":" not in self.output.name
                and not self.output.is_reserved(), "local-windows-csv-required")
        self.target = target
        mapping, _ = project(self.records, target)
        self.preview.update(format="kagishiro-import-csv-v1", target=target, mapping=mapping,
                            fields="mapped columns only", columns=TARGETS[target]["columns"],
                            exposure="PLAINTEXT passwords and mapped fields. Anyone or any sync/backup service with "
                                     "access to this folder can read them. Use a private local non-synced folder. "
                                     "After import, remove the CSV. No attachments, Vault IDs or history in CSV.")
        self.intent[4:6] = ["target-csv-export", digest(wire(self.preview))]

    def save(self, password, policy_path, accepted_preview):
        approved = accepted_preview == self.intent[5]
        self.confirm(password, policy_path, approved)
        mapping, data = project(self.records, self.target, render=True)
        require(self.target == self.preview["target"] and mapping == self.preview["mapping"], "mapping-changed")
        rows = sum(row["csvRecord"] is not None for row in mapping)
        require(rows > 0, "no-mapped-items")
        write_confirmed(self.output, data, self.current)
        return dict(operation=self.intent[-1], target=self.target, format=self.preview["format"],
                    output=str(self.output), rows=rows, sha256=digest(data), previewSha256=self.intent[5])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("deployment", type=Path)
    cli.add_argument("profile", type=Path)
    cli.add_argument("policy_key", type=Path)
    cli.add_argument("target", choices=TARGETS)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    cfg = json.loads(args.deployment.read_bytes())
    device = Client(cfg, *profile_file(args.profile, getpass.getpass("Unlock Owner profile: "), cfg, False), cfg["caPem"])
    device.login({"ownerCode": getpass.getpass("Local Owner code: "), "mfaCode": getpass.getpass("Local MFA code: ")})
    job = CsvExport(device, args.output, args.target)
    print(json.dumps(job.preview, indent=2, ensure_ascii=False))
    if input("Accept the listed omissions and plaintext location? [yes/no] ").strip() != "yes":
        print("Cancelled")
        return
    receipt = job.save(getpass.getpass("Re-enter original Master Password: "), args.policy_key, digest(wire(job.preview)))
    print(json.dumps(receipt, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
