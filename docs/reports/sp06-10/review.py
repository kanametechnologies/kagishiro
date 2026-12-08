"""Reconcile SP06-10 source-side evidence. Optionally check the actual Owner CSVs."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGETS = {"1password": (4, 18), "apple-passwords": (2, 10)}


def review(path, check_csv):
    data = json.loads(path.read_bytes())
    assert data["expectedActiveItems"] == 8 and data["backupCut"] == 11
    for name, (rows, fields) in TARGETS.items():
        result = data["targets"][name]
        decisions = result["decisions"]
        assert len({row["id"] for row in decisions}) == 8
        assert len([r for r in decisions if r["sourceValuesMatched"]]) == rows
        assert sum(len(row["mapped"]) for row in decisions) == fields
        assert sum(len(row["omittedAttachments"]) for row in decisions) == 2
        assert all(row["sourceValuesMatched"] == (row["csvRecord"] is not None) for row in decisions)
        assert sorted(row["csvRecord"] for row in decisions if row["csvRecord"]) == list(range(2,rows+2))
        decisions = {row["fixture"]:row for row in decisions}
        assert decisions["web"]["version"] == 2 and decisions["app-only"]["skipReason"] == "no-associated-web-url"
        assert decisions["app-web"]["omittedCustom"] == ["bundleID"]
        assert set(result["refused"]) >= {"cancel","unconfirmed-differences","wrong-password","expired"}
        assert all(outcome["files"] == 0 for outcome in result["refused"].values())
        assert result["interruption"]["flushedBytes"] > 0 and not result["interruption"]["readableOutputAfterKill"]
        assert result["preexistingOutputPreserved"] and result["previewPathMatches"]
        receipt = result["retry"]
        assert receipt["rows"] == rows and receipt["target"] == name and len(receipt["sha256"]) == 64
        if check_csv:
            selected = ROOT/".trial/sp06-10"/data["project"]/"Owner Selected"
            output = (ROOT/receipt["output"]).resolve()
            assert output == (selected/(name+".csv")).resolve()
            assert hashlib.sha256(output.read_bytes()).hexdigest() == receipt["sha256"]
            with output.open(encoding="utf-8",newline="") as stream:
                assert len(list(csv.DictReader(stream, strict=True))) == rows
    if "observations" in data:
        for info in data["observations"].values():
            scans = info["surfaces"]
            surfaces = [*scans["https"].values(), *(v for k,v in scans.items() if k!="https")]
            assert all(v["bytes"] > 0 and v["hits"] == 0 for v in surfaces)
            assert info["positiveControlHits"] > 0
        assert set(data["observations"]) == {"marker","testCardNumber"}
        for result in data["targets"].values():
            assert result["refused"]["expired-after-flush"]["authorizationChecks"] == 2
            assert result["interruption"]["beforeKillReadDenied"]["error"] == "PermissionError"
        source = ROOT/"clients/shared/import-csv"
        assert data["sourceSha256LF"] == {p.name:hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                                          for p in source.glob("*.py")}
    return data["project"]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--owner-files", action="store_true", help="also read original local synthetic CSV files")
    args = cli.parse_args()
    if not __debug__:
        raise ValueError("assertions required")
    runs = {review(HERE/name, args.owner_files) for name in ("acceptance.json","verification.json")}
    assert len(runs) == 2
    environment = json.loads((HERE/"target-environments.json").read_bytes())
    for target in ("onePassword","applePasswords"):
        assert not environment[target]["targetImportExecuted"] and environment[target]["importedRows"] is None
    print("2 independent Rancher projects verified; 1Password and macOS target readbacks pending.")
