"""Read-only post-run audit of a restored volume. Emits only locators and ciphertext digests."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3


def observe(root):
    with closing(sqlite3.connect((root/"enrollment.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("BEGIN")
        vault,wrap=db.execute("SELECT vault,envelope FROM vaults").fetchone()
        source,=db.execute("SELECT source_id FROM item_backup_cut").fetchone()
        rows=[]
        for seq,item,ver,op,data in db.execute("""SELECT f.seq,f.item_id,f.version,f.operation_id,v.ciphertext
            FROM item_backup_feed f JOIN item_versions v USING(vault_result,item_id,version) ORDER BY f.seq"""):
            obj={"kind":"item","name":item,"revision":ver,"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
            key={"kind":"keywrap","name":"owner-slot","revision":1,"size":len(wrap),"sha256":hashlib.sha256(wrap).hexdigest()}
            objs=[obj,key]
            at=db.execute("SELECT refs_json FROM attachment_version_materials WHERE item_id=? AND version=?",(item,ver)).fetchone()
            for r in json.loads(at[0]) if at else []:
                target=root/"objects"/r["sha256"]
                with target.open("rb") as f:
                    objs.append({**r,"size":target.stat().st_size,"sha256":hashlib.file_digest(f,"sha256").hexdigest()})
            rows.append({"seq":seq,"item":item,"version":ver,"operation":op,"objects":objs})
        return {"source":source,"vault":vault,"versions":rows}


if __name__=="__main__":
    print(json.dumps(observe(Path("/audit"))))
