"""Read-only Ubuntu dpkg lookup for the already packaged local image. No network or package install."""
import argparse
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path


def collect(image, target):
    mapping = {}
    for listing in Path("/var/lib/dpkg/info").glob("*.list"):
        for path in listing.read_text(errors="replace").splitlines():
            mapping[path] = listing.stem
    target.mkdir(parents=True, exist_ok=True)
    records, packages, texts = {}, {}, {}
    with tarfile.open(image) as archive:
        image_item, = json.load(archive.extractfile("manifest.json"))
        for layer in image_item["Layers"]:
            with tarfile.open(fileobj=io.BytesIO(archive.extractfile(layer).read())) as root:
                for entry in root:
                    if not entry.isfile() or entry.name.startswith("app/"):
                        continue
                    path = Path("/") / entry.name
                    matches = path.is_file() and hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(
                        root.extractfile(entry).read()).digest()
                    pkg = mapping.get(str(path.resolve())) or mapping.get(str(path))
                    if not matches or not pkg:
                        raise ValueError("Installed Ubuntu file does not identify packaged bytes: " + entry.name)
                    records[entry.name] = pkg
    for pkg in sorted(set(records.values())):
        version = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", pkg], text=True)
        name = pkg.split(":")[0]
        notice = Path("/usr/share/doc") / name / "copyright"
        text = notice.read_bytes()
        digest = hashlib.sha256(text).hexdigest()
        texts[digest] = text
        packages[pkg] = {"version": version, "copyrightFile": str(notice), "copyrightSHA256": digest}
    notice_file = target / "oci-notices.txt"
    with notice_file.open("wb") as out:
        out.write(b"Kagishiro Windows preview: Ubuntu packages in the local Linux/amd64 image\n\n")
        for name, row in packages.items():
            out.write((name + " " + row["version"] + " | notice " + row["copyrightSHA256"] + "\n").encode())
        for digest, data in texts.items():
            out.write(("\n===== Ubuntu copyright " + digest + " =====\n").encode() + data + b"\n")
        # Debian copyright files may reference /usr/share/common-licenses or refer to them by name.
        common = Path("/usr/share/common-licenses")
        for item in sorted(common.iterdir()):
            if item.is_file():
                out.write(("\n===== /usr/share/common-licenses/" + item.name + " =====\n").encode() + item.read_bytes() + b"\n")
    (target / "oci-provenance.json").write_text(json.dumps({"packages": packages, "files": records,
        "layer": image_item["Layers"], "noticesSHA256": hashlib.sha256(notice_file.read_bytes()).hexdigest()},
        sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(f"{len(records)} byte-matched Linux files; {len(packages)} installed package versions; {len(texts)} distinct copyright files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("target", type=Path)
    a = parser.parse_args()
    collect(a.image, a.target)
