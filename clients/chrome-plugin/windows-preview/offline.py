"""Build a portable trial ZIP and materialize it for one verified local installation."""
import argparse
import hashlib
import html
import io
import json
from pathlib import Path
import re
import socket
import ssl
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
PLUGIN = HERE.parent
ROOT = PLUGIN.parents[1]
LOCAL = ROOT / "core/infra/local"
sys.path[:0] = [str(PLUGIN), str(LOCAL / "chrome-devices")]
import build as binding
import control

VERSION = "0.1.0-preview.3"
PROTOCOL = binding.stack.FORMAT
PLACEHOLDER = "KAGISHIRO_LOCAL_ORIGIN"
READER = "KAGISHIRO_READER_ORIGIN"
PRODUCT = "kagishiro-chrome-preview-v1"
SHA = lambda data: hashlib.sha256(data).hexdigest()


def build_zip(binaries, output):
    # Reuse the complete, tested Chrome package recipe with a disposable public scope.
    # Only the approved template and immutable, transport-neutral resources leave the build.
    sys.path.insert(0, str(LOCAL / "chrome-stack"))
    import local_stack
    demo = dict(protocol=PROTOCOL, origin="https://127.0.0.1:65534",
                caSha256="0"*64, leafSha256="1"*64, deployment="local-"+"0"*24,
                vault="vault-"+"0"*24, source="0"*32)
    with TemporaryDirectory() as tmp:
        target = Path(tmp) / "package"
        control.package(demo, {}, binaries, target)
        local_stack.management.prepare(target)
        local_stack.items.package(target)
        local_stack.documents.package(target)
        with ZipFile(target / "chromium.zip") as old:
            package = {n: old.read(n) for n in old.namelist()}
    for key in ("deployment.json", "pair-trust.json", "reader-trust.json"):
        del package[key]
    manifest = json.loads(package.pop("manifest.json"))
    policy = manifest["content_security_policy"]["extension_pages"]
    if policy.count(demo["origin"]) != 1:
        raise ValueError("Unexpected Chrome CSP template")
    manifest["content_security_policy"]["extension_pages"] = policy.replace(demo["origin"], PLACEHOLDER + " " + READER)
    manifest["host_permissions"].append("http://127.0.0.1/*")
    package["endpoint.js"] = b"export const {origin} = await (await fetch(chrome.runtime.getURL('deployment.json'))).json();\n"
    package["management-origin.js"] = (
        b"const KG_MANAGEMENT_ORIGIN = chrome.runtime.getManifest().content_security_policy.extension_pages"
        b".split(';').map(x => x.trim()).find(x => x.startsWith('connect-src ')).split(' ')[2];\n")
    immutable = {"chromium/"+n: data for n, data in package.items()}
    immutable["manifest.template.json"] = binding.json_bytes(manifest)
    immutable["THIRD_PARTY_NOTICES.txt"] = (ROOT/"docs/third-party/windows-preview/pairing-notices.txt").read_bytes()
    if any(demo["origin"].encode() in data for data in immutable.values()):
        raise ValueError("Leftover build-time origin")
    meta = dict(format=PRODUCT, version=VERSION, protocol=PROTOCOL,
                files={name: SHA(data) for name, data in immutable.items()})
    immutable["metadata.json"] = binding.json_bytes(meta)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream, ZipFile(stream, "w") as archive:
        for name, data in sorted(immutable.items()):
            member = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            archive.writestr(member, data, compress_type=ZIP_DEFLATED)
    return {"archive": str(output), "sha256": SHA(output.read_bytes()), "files": len(immutable)}


def read_verified(package, expected):
    if not package.is_file():
        raise ValueError("找不到 Chrome 離線 ZIP。請從同一份發布資料夾重新選取。")
    if package.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("Chrome ZIP 大小超出此試用版上限。")
    data = package.read_bytes()
    if not re.fullmatch(r"[a-f0-9]{64}", expected) or SHA(data) != expected:
        raise ValueError("Chrome ZIP 與驗簽清單不符。請重新選取該版原始套件。")
    with ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if (len(names) != len(set(n.casefold() for n in names)) or
                sum(i.file_size for i in archive.infolist()) > 32*1024*1024):
            raise ValueError("Chrome ZIP 清冊不符。")
        meta = json.loads(archive.read("metadata.json"))
        if (meta.get("format"), meta.get("version"), meta.get("protocol")) != (PRODUCT, VERSION, PROTOCOL):
            raise ValueError("插件版本或協議不相容。請選取與後端相同版本的 ZIP。")
        if set(names) != set(meta["files"]) | {"metadata.json"}:
            raise ValueError("Chrome ZIP 含未登記項目。")
        raw = {}
        for name in meta["files"]:
            if name not in ("manifest.template.json", "THIRD_PARTY_NOTICES.txt"):
                parts = name.split("/")
                if (parts[0] != "chromium" or len(parts) < 2 or
                    any(not re.fullmatch(r"[a-zA-Z0-9_-]+([.][a-zA-Z0-9_-]+)*", part)
                        or Path(part).is_reserved() for part in parts)):
                    raise ValueError("Invalid Chrome ZIP member")
            value = archive.read(name)
            if SHA(value) != meta["files"][name]:
                raise ValueError("Chrome ZIP 逐檔摘要不符。")
            raw[name] = value
        return raw


def reader_origin(installation):
    path = installation / "reader-port.json"
    if not path.exists():
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        with path.open("x", encoding="ascii") as out:
            json.dump(port, out)
    port = json.loads(path.read_bytes())
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("災備讀者埠配置不符。")
    return "http://127.0.0.1:" + str(port)


def materialize(package, digest, installation, directory):
    raw = read_verified(package, digest)
    del raw["THIRD_PARTY_NOTICES.txt"]
    pins = binding.prepare(installation)
    config = json.loads((installation / "deployment.json").read_bytes())
    project = binding.stack.Stack(config)
    trust = control.control(project, "device-pair-trust", {})
    if (set(trust) != {"public","scope"} or not isinstance(trust["public"], str)
            or any(trust["scope"][k] != pins[k] for k in ("deployment","vault"))):
        raise ValueError("本機配對資料與目前部署不符。")
    manifest = json.loads(raw.pop("manifest.template.json"))
    csp = manifest["content_security_policy"]["extension_pages"]
    if csp.count(PLACEHOLDER) != 1 or csp.count(READER) != 1:
        raise ValueError("Chrome Manifest 模板不符。")
    authority = reader_origin(installation)
    manifest["content_security_policy"]["extension_pages"] = csp.replace(PLACEHOLDER, pins["origin"]).replace(READER, authority)
    files = {name.removeprefix("chromium/"): value for name,value in raw.items()}
    scoped = {"manifest.json": manifest, "deployment.json": pins, "pair-trust.json": trust}
    reader = installation / "reader-trust.json"
    value = json.loads(reader.read_bytes()) if reader.exists() else None
    if value and (value["authority"] != authority or any(value[k] != pins[k] for k in ("deployment", "source", "vault"))):
        raise ValueError("災備範圍與原部署不符。")
    scoped["reader-trust.json"] = value
    if files.keys() & scoped.keys():
        raise ValueError("Chrome ZIP 覆蓋本機配置。")
    files.update({name: binding.json_bytes(obj) for name,obj in scoped.items()})
    directory = directory.absolute()
    if any(p.is_symlink() or getattr(p,"is_junction",lambda:False)() for p in (directory,*directory.parents)):
        raise ValueError("請選擇專用本機資料夾。")
    directory.parent.mkdir(parents=True, exist_ok=True)
    ledger = {name:SHA(data) for name,data in files.items()}
    if directory.exists():
        active = {}
        for p in directory.rglob("*"):
            if p.is_symlink() or getattr(p,"is_junction",lambda:False)():
                raise ValueError("插件目錄包含重新導向。")
            if p.is_file():
                active[p.relative_to(directory).as_posix()] = SHA(p.read_bytes())
        if active != ledger:
            raise ValueError("這個固定路徑已有不同插件或部署，請核對原始安裝；現有資料已保留。")
    else:
        with TemporaryDirectory(dir=directory.parent) as work:
            staging = Path(work)/"extension"
            for name,data in files.items():
                path = staging/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            staging.rename(directory)
    ca = directory.parent / "installation-ca.crt"
    ca.write_bytes(ssl.PEM_cert_to_DER_cert(config["caPem"]))
    if SHA(ca.read_bytes()) != pins["caSha256"]:
        raise ValueError("本機憑證摘要不符。")
    receipt = dict(directory=str(directory), profile=str(directory.parent/"profile"), caFile=str(ca),
                   caSha256=pins["caSha256"], deployment=pins["deployment"], vault=pins["vault"],
                   archiveSha256=digest, guide=str(directory.parent/"chrome-guide.html"))
    guide = (HERE/"guide.html").read_text(encoding="utf-8")
    for key,value in receipt.items():
        guide = guide.replace("{{"+key+"}}",html.escape(value))
    Path(receipt["guide"]).write_text(guide, encoding="utf-8")
    (directory.parent/"chrome-files.json").write_bytes(binding.json_bytes({"receipt":receipt,"files":ledger}))
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    build = modes.add_parser("build")
    build.add_argument("binaries", type=Path)
    build.add_argument("archive", type=Path)
    prepare = modes.add_parser("prepare")
    prepare.add_argument("installation", type=Path)
    prepare.add_argument("archive", type=Path)
    prepare.add_argument("directory", type=Path)
    prepare.add_argument("--sha256", required=True, help="Digest from the verified signed release manifest")
    args = parser.parse_args()
    try:
        result = (build_zip(args.binaries, args.archive) if args.mode=="build" else
                  materialize(args.archive,args.sha256,args.installation,args.directory))
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        parser.exit(2, json.dumps({"error":str(exc)})+"\n")
    print(json.dumps(result))
