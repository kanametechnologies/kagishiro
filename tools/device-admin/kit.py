"""Create an offline, deployment-pinned local device confirmation page."""
import argparse
import json
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "core/enrollment/device-admin"


def build(directory, origin, deployment):
    if not re.fullmatch(r"https://127\.0\.0\.1:[1-9][0-9]{0,4}",origin) or not 0 < int(origin.rsplit(":",1)[1]) < 65536:
        raise ValueError("expected local HTTPS origin")
    if not re.fullmatch(r"local-[0-9a-f]{24}",deployment):
        raise ValueError("expected trusted local deployment identifier")
    directory.mkdir(parents=True, exist_ok=False)
    for name in ("signer.js","signer.html"):
        shutil.copyfile(SOURCE/name,directory/name)
    shutil.copyfile(ROOT/"clients/shared/vault-editor/profile.js", directory/"profile.js")
    shutil.copyfile(ROOT/"clients/shared/local-transport/page.js", directory/"identity.js")
    (directory/"endpoint.js").write_text("export const origin="+json.dumps(origin)+",deployment="+
                                          json.dumps(deployment)+";\n",encoding="utf-8")
    manifest={"manifest_version":3,"name":"Kagishiro 本機設備確認","version":"0.5.0",
              "action":{"default_popup":"signer.html"},"options_ui":{"page":"signer.html","open_in_tab":True},
              "content_security_policy":{"extension_pages":"default-src 'self'; object-src 'none'; connect-src 'none'; form-action 'none'"}}
    (directory/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False),encoding="utf-8")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path)
    parser.add_argument("--origin",required=True)
    parser.add_argument("--deployment",required=True)
    args=parser.parse_args()
    build(args.directory,args.origin,args.deployment)
