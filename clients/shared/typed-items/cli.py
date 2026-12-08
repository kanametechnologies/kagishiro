"""Use the SP06 typed item model with a local deployment and an encrypted device profile."""
import argparse
from getpass import getpass
import json
from pathlib import Path
import sys

from items import Items, ItemConflict, RemovedItem, AttachmentClientRequired
from client import Client, profile_file
from stack import Stack


def display_summary(row):
    brief = {k:row[k] for k in ("id","version","type")}
    brief["title"] = row["fields"]["title"]
    if row.get("readOnly"):
        brief["fileClientRequiredForChanges"] = True
    return brief


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["list", "get", "create", "update", "remove"])
    parser.add_argument("deployment", type=Path)
    parser.add_argument("profile", type=Path)
    parser.add_argument("--id")
    parser.add_argument("--version", type=int)
    parser.add_argument("--show-fields", action="store_true", help="display private fields for an explicit get")
    args = parser.parse_args()
    if args.action in {"get","update","remove"} and not args.id:
        parser.error("provide an opaque --id")
    if args.action in {"update","remove"} and (args.version is None or args.version <= 0):
        parser.error("provide the selected positive --version")
    if args.show_fields and args.action != "get":
        parser.error("--show-fields applies to one selected item")
    config = json.loads((args.deployment/"deployment.json").read_bytes())
    password = getpass("Test Master Password: ")
    profile, secret = profile_file(args.profile, password, config, False)
    client = Client(config, profile, secret, config["caPem"])
    client.login(Stack(config).admin("codes"))
    items = Items(client)
    try:
        if args.action == "list":
            result = [display_summary(row) for row in items.list()]
        elif args.action == "get":
            row = items.get(args.id)
            result = row if args.show_fields else display_summary(row)
        elif args.action == "remove":
            result = items.remove(args.id,args.version)
        else:
            value = json.load(sys.stdin)
            if args.action == "create":
                result = items.create(value["type"],value["fields"],value.get("custom"))
            else:
                result = items.modify(args.id,args.version,value["fields"],value.get("custom"))
    except RemovedItem:
        raise SystemExit("Item removed from normal selection.") from None
    except ItemConflict:
        raise SystemExit("Another device changed this item. Fetch it again before editing.") from None
    except AttachmentClientRequired:
        raise SystemExit("Use the file client to change this item and preserve its attachments.") from None
    print(json.dumps(result,ensure_ascii=False,indent=2))


if __name__ == "__main__":
    main()
