"""Build the local Chromium pairing page with recipient delivery actions."""
from pathlib import Path
import runpy
import shutil
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
BASE = runpy.run_path(str(ROOT / "tools/pair-request/build.py"))


def bind(artifacts, trust):
    ext = BASE["bind"](artifacts, trust)
    files = ROOT / "clients/shared/pair-delivery"
    shutil.copyfile(files / "delivery.js", ext / "delivery.js")
    page = ext / "pair.html"
    page.write_text(page.read_text("utf-8").replace("</main>", (files / "section.html").read_text("utf-8") + "</main>"), "utf-8")
    with ZipFile(ext.parent / "pair-chromium.zip", "w") as archive:
        for path in sorted(ext.iterdir()):
            archive.write(path, path.name)
    return ext
