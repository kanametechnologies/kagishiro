"""Check defensive projections using disposable copies of a real, settled SP04-07 ledger."""
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, "/app/core/server/items")
from store import BACKUP_PROGRESS, backup_status


def cases(database, public_vault, item):
    modifications = {
        "wrong-source": "UPDATE binding SET source='wrong'",
        "wrong-vault": "UPDATE binding SET vault='wrong'",
        "baseline-unconfirmed": "DELETE FROM initial_cut",
        "wrong-baseline": "UPDATE initial_cut SET cut=cut+1",
        "wrong-sequence": "UPDATE delivery SET seq=seq+100 WHERE version=2",
        "wrong-operation": "UPDATE delivery SET op='other' WHERE version=2",
        "wrong-ciphertext": "UPDATE delivery SET item_sha='wrong' WHERE version=2",
        "mismatched-receipt": "UPDATE delivery SET intended_sha='wrong' WHERE version=2",
        "not-settled": "UPDATE delivery SET settled_ns=NULL WHERE version=2",
        "only-v1-confirmed": "UPDATE delivery SET receipt_sha=NULL,settled_ns=NULL WHERE version=2",
    }
    responses = {}
    with TemporaryDirectory() as tmp, closing(sqlite3.connect(Path(database).as_uri()+"?mode=ro", uri=True)) as source:
        source.execute("BEGIN")
        (vault_result,) = source.execute("SELECT DISTINCT vault_result FROM item_versions WHERE item_id=?", (item,)).fetchone()
        with closing(sqlite3.connect(BACKUP_PROGRESS.as_uri()+"?mode=ro", uri=True)) as original:
            for label, sql in modifications.items():
                target = Path(tmp, label + ".sqlite")
                with closing(sqlite3.connect(target)) as copy:
                    original.backup(copy)
                    copy.execute(sql)
                    copy.commit()
                response = backup_status(source, vault_result, public_vault, item, progress_path=target)
                expected = 1 if label == "only-v1-confirmed" else None
                assert response == {"id": item, "sourceVersion": 2, "recoverableVersion": expected,
                                    "observed": expected is not None}
                responses[label] = response
    return responses


if __name__ == "__main__":
    print(json.dumps(cases(*sys.argv[1:])))
