"""Produce the normal local editor plus an acceptance-only background lifecycle witness."""
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
editor = runpy.run_path(str(ROOT/"clients/shared/vault-editor/build.py"))
observation = b"""
const dailyEpoch = crypto.randomUUID();
extension.runtime.onMessage.addListener((m,sender,reply) => {
  if (sender.id === extension.runtime.id && m === 'daily-background-witness') {
    reply(dailyEpoch);
  }
});
"""


def main():
    out, origin = Path(sys.argv[1]), sys.argv[2]
    editor["build"](out,origin,False,True)
    for name in ("chromium","firefox"):
        folder = out/name
        file = folder/"background.js"
        file.write_bytes(file.read_bytes()+observation)
        parts = {p.name:p.read_bytes() for p in folder.iterdir()}
        archive = editor["base"]["BUILDER"]["package_zip"](parts)
        (out/(name+".zip")).write_bytes(archive)
        editor["base"]["BUILDER"]["check_target"](out,name,parts,archive)


if __name__=="__main__":
    main()
