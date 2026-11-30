"""Run both SP01-02 ACs from two empty directories and write a new JSON report."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from uuid import uuid4

from verify import ANSWERS, verify


ROOT = Path(__file__).resolve().parents[1]


def inventory(root):
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*")) if path.is_file()
    }


def run_tool(working_dir, *args):
    return subprocess.run([sys.executable, "-I", "fixture.py", *args], cwd=working_dir,
                          capture_output=True, text=True, encoding="utf-8")


def round_trip(sandbox):
    sandbox.mkdir()
    empty = list(sandbox.iterdir()) == []
    shutil.copyfile(ROOT / "fixture.py", sandbox / "fixture.py")
    initial_files = sorted(p.name for p in sandbox.iterdir())
    run_tool(sandbox, "build", "output").check_returncode()
    output = sandbox / "output"
    hashes = inventory(output)
    checks = [verify(output / stage, stage) for stage in ("S0", "S1", "L")]
    reads = {}
    for stage in ("S0", "S1", "L"):
        sample = run_tool(sandbox, "read", "output/" + stage, "P3")
        sample.check_returncode()
        actual = json.loads(sample.stdout)
        version, label = ANSWERS["stages"][stage]["live"]["P3"]
        expected = {"itemId": "P3", "version": version, "fields": {"label": label}}
        reads[stage] = {"itemId": actual["itemId"], "version": actual["version"],
                        "fieldMatches": actual == expected,
                        "matchesBrowserFile": actual == json.loads((output / stage / "p3.json").read_bytes())}
    deleted = run_tool(sandbox, "read", "output/S1", "P2")
    wrong = verify(output / "S1", "L")
    expected_mismatches = {"items.P3.version", "items.P3.fields.password", "view.P3.version", "view.P3.fields.label"}
    return {
        "startedEmpty": empty, "inputsProvidedToTool": initial_files, "hashes": hashes, "snapshotChecks": checks,
        "readsWithoutAnswerKey": reads, "deletedItemRead": {"exit": deleted.returncode, "valuePrinted": bool(deleted.stdout)},
        "S1ComparedWithL": {"passedComparison": wrong["passed"], "mismatches": wrong["mismatches"]},
        "AC01": empty and all(c["passed"] for c in checks),
        "AC02": (initial_files == ["fixture.py"] and deleted.returncode == 1 and not deleted.stdout
                 and all(r["fieldMatches"] and r["matchesBrowserFile"] for r in reads.values())
                 and not wrong["passed"] and set(wrong["mismatches"]) == expected_mismatches),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="new output JSON; an existing report is never overwritten")
    args = parser.parse_args()
    scratch = args.report.resolve().parent / ("sp01-02-work-" + uuid4().hex)
    scratch.mkdir()
    try:
        rounds = [round_trip(scratch / name) for name in ("round-1", "round-2")]
    finally:
        shutil.rmtree(scratch)
    published = inventory(ROOT / "snapshots")
    identical = rounds[0]["hashes"] == rounds[1]["hashes"] == published
    ac01 = identical and all(r["AC01"] for r in rounds)
    ac02 = all(r["AC02"] for r in rounds)
    evidence = {
        "story": "SP01-02", "fixtureVersion": 1,
        "executedAtUTC": datetime.now(timezone.utc).isoformat(), "platform": platform.platform(),
        "python": platform.python_version(), "checkedBy": "Codex SP01-02 review runner",
        "generatorSHA256": hashlib.sha256((ROOT / "fixture.py").read_bytes()).hexdigest(),
        "expectedAnswersSHA256": hashlib.sha256((ROOT / "review" / "answers.json").read_bytes()).hexdigest(),
        "rounds": rounds, "publishedBytesMatchBothRuns": identical,
        "AC01": ac01, "AC02": ac02, "technicalPass": ac01 and ac02,
    }
    with args.report.open("x", encoding="utf-8", newline="\n") as report:
        json.dump(evidence, report, ensure_ascii=False, indent=2)
        report.write("\n")
    print(f"AC01={ac01} AC02={ac02} identical={identical} report={args.report}")
    return 0 if evidence["technicalPass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
