"""Cross-check the saved public item, source-event and independent backup receipts."""
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
CORE = ("id", "version", "operationId", "ciphertextSha256")


def check(path):
    d = json.loads(path.read_bytes())
    a, b, c = (d[k] for k in ("AC01", "AC02", "AC03"))
    identity, backup, device = (d[k] for k in ("identity", "backupInstallation", "devices"))
    assert d["story"] == "SP07-06" and "Rancher Desktop" in d["engine"] and d["browser"].startswith("Chrome/")
    assert backup["ready"] and backup["sourceId"] == identity["source"] and backup["vaultId"] == identity["vault"]
    assert backup["sourceVolume"] == identity["volume"] != backup["archiveVolume"]
    assert device["chrome"] != device["reader"] and device["extractable"] is False
    feed = {(r["id"], r["version"]): r for r in b["sourceFeed"]}
    jobs = {(r["item"], r["version"]): r for r in b["backupReceipts"]}
    assert len(feed) == len(b["sourceFeed"]) == len(jobs) == len(b["backupReceipts"]) == 7
    assert feed.keys() == jobs.keys()
    for key, r in feed.items():
        job = jobs[key]
        assert (r["seq"], r["operationId"], r["ciphertextSha256"]) == (job["seq"], job["op"], job["item_sha"])
        assert re.fullmatch("[a-f0-9]{64}", job["receipt_sha"])

    def receipt(row, actor):
        match = feed[row["id"], row["version"]]
        assert all(match[k] == row[k] for k in CORE) and match["device"] == device[actor]

    twin = a["sameTitleTwin"]
    assert twin["unchanged"] and twin["receipt"]["version"] == 1
    receipt(twin["receipt"], "reader")
    for kind, keys in (("login", {"title", "username", "password", "site", "notes"}), ("secure-note", {"title", "text"})):
        first, second = a[kind]
        assert first["id"] == second["id"] != twin["receipt"]["id"]
        assert (first["version"], second["version"]) == (1, 2)
        assert first["customMapSha256"] != second["customMapSha256"]
        for row in (first, second):
            assert set(row["fields"]) == keys and row["type"] == kind
            assert all(re.fullmatch("[a-f0-9]{64}", h) for h in [*row["fields"].values(), row["customMapSha256"]])
            receipt(row, "chrome")
            assert any(r["method"] == "GET" and r["path"] == "/items/"+row["id"]+"/record" for r in d["requests"])
    race = b["conflict"]
    assert race["sameBaseVersion"] == 2 and race["winner"]["version"] == 3 and "版本衝突" in race["display"]
    assert all(race["winner"][k] == race["afterPull"][k] for k in CORE)
    receipt(race["winner"], "reader")
    assert b["v4"]["version"] == 4 and b["v4"]["id"] == race["winner"]["id"]
    receipt(b["v4"], "chrome")
    first, second = b["sameWireAttempts"]
    assert first == second and first["operationId"] == b["v4"]["operationId"]
    assert first["ciphertextSha256"] == b["v4"]["ciphertextSha256"] and d["requests"].count(first) == 2
    assert "待備份" in b["pending"] and b["backedUp"] == "已備份 · 可還原 v4"
    assert c["defaultPasswordMasked"] and c["offline"]["detailsClosed"] and "失敗" in c["offline"]["display"]
    assert c["manualLock"] == c["chromeRestart"] == {"hidden":True, "newPUTs":0, "passwordInputs":0, "selectedFields":0}
    stats = c["scan"]["surfaces"]
    assert len(d["requests"]) == stats["chromeRequests"]["buffers"] and all(s["hits"] == 0 for s in stats.values())
    assert all(stats[k]["bytes"] > 0 for k in ("chromeRequests", "decodedRequestCiphertexts", "extensionStorage", "sourceLogs/backend"))
    assert sum(c["profileStorage"].values()) == stats["extensionStorage"]["buffers"]
    if "untouchedPassword" in c:
        untouched = c["untouchedPassword"]
        assert untouched["emptyInputBeforeUse"] and untouched["modifiedOnly"] == "notes"
        after = untouched["afterEdit"]
        assert after["id"] == b["v4"]["id"] and after["version"] == 5
        assert after["fields"]["password"] == b["v4"]["fields"]["password"] and after["fields"]["notes"] != b["v4"]["fields"]["notes"]
    return d


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("run without -O")
    runs = [check(HERE/file) for file in ("chrome-items.json", "repeat.json", "tab-lock.json")]
    for k in ("source", "vault", "volume", "installation", "deployment"):
        assert len({r["identity"][k] for r in runs}) == len(runs)
    assert len({r["devices"]["chrome"] for r in runs}) == len(runs)
    assert all("untouchedPassword" in r["AC03"] for r in runs[1:])
    assert runs[-1]["AC03"]["switchTab"] == runs[-1]["AC03"]["manualLock"]
    print("SP07-06 AC01/AC02/AC03: three independent Chrome/Rancher runs verified")
