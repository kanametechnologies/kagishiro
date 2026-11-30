"""Generate and read v1 synthetic Vault history. Requires only Python 3."""
import argparse
import json
from pathlib import Path


def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def record(kind, title, **fields):
    return {"type": kind, "title": title, "version": 1, "fields": fields}


def project_item(vault, item_id):
    item = vault["items"][item_id]
    if item["type"] != "login":
        raise ValueError(f"{item_id} is not a login fixture")
    return {"itemId": item_id, "version": item["version"], "fields": {"label": item["fields"]["password"]}}


def write_state(dest, state):
    dest.mkdir()
    (dest / "vault.json").write_bytes(json_bytes(state))
    (dest / "attachment.bin").write_bytes(bytes([0, 255, 13, 10, 26, 128, 127, 254, 1, 0, 240, 15]))
    (dest / "p3.json").write_bytes(json_bytes(project_item(state, "P3")))


def build(root):
    root.mkdir(exist_ok=False)
    binding = {"version": 1, "sms": "TEST-SMS-A", "email": "owner@example.invalid"}
    state = {
        "format": "kagishiro-history-fixture/1",
        "vaultId": "vault-fixture",
        "ownerId": "owner-fixture",
        "items": {
            "P1": record("login", "同名入口", username="甲", password="demo-p1-old", url="https://a.example.invalid"),
            "P2": record("login", "同名入口", username="乙", password="demo-p2-old", url="https://b.example.invalid"),
            "P3": record("login", "旅途入口", username="丙", password="demo-p3-old", url="https://c.example.invalid"),
            "W1": record("password", "獨立密碼", password="demo-standalone"),
            "I1": record("identity", "合成證件", number="TEST-ID-123", holder="測試者"),
            "C1": record("contact", "聯絡人", name="測試聯絡人", email="contact@example.invalid"),
            "A1": record("address", "多行地址", address="合成街 1 號\n第二層"),
            "N1": record("secure-note", "筆記", text="合成內容\n第二行"),
            "F1": record("file", "測試附件", attachmentId="att-01"),
        },
        "tombstones": {},
        "devices": {"device-A": "authorized", "device-C": "authorized"},
        "requests": {"pending-01": "pending"},
        "contactAtSnapshot": binding,
        "attachments": {"att-01": {"path": "attachment.bin", "length": 12, "ownerItem": "F1"}},
    }
    write_state(root / "S0", state)
    state["items"]["P1"]["version"] += 1
    state["items"]["P1"]["fields"]["password"] = "demo-p1-new"
    removed = state["items"].pop("P2")
    state["tombstones"]["P2"] = removed["version"] + 1
    state["devices"]["device-C"] = "revoked"
    write_state(root / "S1", state)
    state["items"]["P3"]["version"] += 1
    state["items"]["P3"]["fields"]["password"] = "demo-p3-new"
    write_state(root / "L", state)
    # The separate authority changes after L. Historical snapshots keep V1.
    authority = {"vaultId": state["vaultId"], "ownerId": state["ownerId"], "currentVersion": 2,
                 "bindings": [binding, dict(binding, version=2, sms="TEST-SMS-B")]}
    (root / "contact-authority.json").write_bytes(json_bytes(authority))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build", help="write all fixtures to a new directory").add_argument("directory", type=Path)
    reader = commands.add_parser("read", help="read the selected login as a browser fixture")
    reader.add_argument("directory", type=Path, help="one snapshot directory")
    reader.add_argument("item_id", nargs="?", default="P3")
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args.directory)
        else:
            vault = json.loads((args.directory / "vault.json").read_bytes())
            print(json.dumps(project_item(vault, args.item_id), ensure_ascii=True))
    except (OSError, KeyError, ValueError) as error:
        parser.exit(1, f"fixture: {error}\n")


if __name__ == "__main__":
    main()
