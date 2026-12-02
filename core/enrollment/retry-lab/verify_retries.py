"""Run SP03-03 on disposable local stores and optionally save the redacted E04 evidence."""
import argparse
import hashlib
import json
import os
import platform
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from importlib import import_module
from pathlib import Path

import cryptography

HERE = Path(__file__).resolve().parent
COMMIT_LAB = HERE.parent / "commit-lab"
ROOT = HERE.parents[2]
sys.path[:0] = [str(COMMIT_LAB), str(COMMIT_LAB.parent)]

from enrollment import CHALLENGE_TICKS, RESULT_RETENTION_TICKS
from interruptions import run_interruptions
from races import run_races

VECTOR_SHA = import_module("commit-lab.exercise").VECTOR_SHA


def source_hashes():
    files = [Path(__file__).resolve(), HERE / "races.py", HERE / "interruptions.py",
             COMMIT_LAB / "enrollment.py", COMMIT_LAB / "exercise.py",
             ROOT / "core/auth/device-proof-lab/protocol.py", ROOT / "docs/stories/sprint-03/sp03-03.md"]
    return {f.relative_to(ROOT).as_posix(): hashlib.sha256(f.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for f in files}


def main():
    if not __debug__:
        raise SystemExit("Run without -O to enable the acceptance checks.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new evidence file in an existing directory")
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error("choose a new evidence file")
    started = datetime.now(timezone.utc).isoformat()
    versions = source_hashes()
    with tempfile.TemporaryDirectory(prefix="sp03-03-", dir=HERE) as directory:
        base = Path(directory)
        races = run_races(base)
        interruptions = run_interruptions(base)
    assert len(races) == 6 and len(interruptions) == 2
    assert source_hashes() == versions, "sources changed during acceptance"
    evidence = {
        "story": "SP03-03", "startedUTC": started, "finishedUTC": datetime.now(timezone.utc).isoformat(),
        "pid": os.getpid(), "platform": platform.platform(), "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version, "cryptography": cryptography.__version__,
        "sourceSha256LF": versions, "envelopeSha256": VECTOR_SHA, "resultRetentionTicks": RESULT_RETENTION_TICKS,
        "challengeTicks": CHALLENGE_TICKS, "countOrder": ["owners", "vaults", "devices", "consumptions"],
        "AC01": races, "AC02": interruptions, "verdict": {"AC01": "pass", "AC02": "pass"},
    }
    if args.output:
        with args.output.open("x", encoding="utf8", newline="\n") as target:
            json.dump(evidence, target, indent=2, ensure_ascii=False)
            target.write("\n")
    print(json.dumps({"verdict": evidence["verdict"], "AC01Cases": len(races), "AC02Cases": len(interruptions)}))


if __name__ == "__main__":
    main()
