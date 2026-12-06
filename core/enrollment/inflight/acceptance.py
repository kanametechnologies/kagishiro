"""Private Unix-socket controls for deterministic scheduling in a disposable Rancher project."""
from contextlib import closing
import threading
import uuid
if __package__:
    from .service import Inflight, Handler, rt
else:
    from service import Inflight, Handler, rt


class Controlled(Inflight):
    barrier_timeout = 18

    def __enter__(self):
        super().__enter__()
        self.barriers={}
        self.barrier_lock=threading.Lock()
        return self

    def before_effect(self, operation, kind):
        with self.barrier_lock:
            gate=self.barriers.get((operation,kind)) or self.barriers.get(("next",kind))
        if gate:
            gate[2].append(operation)
            gate[0].set()
            if not gate[1].wait(self.barrier_timeout):
                raise RuntimeError("private acceptance pause timed out")

    def admin(self, op, body):
        if op=="flow-arm":
            key=(body["operation"],body["kind"])
            with self.barrier_lock:
                self.barriers[key]=(threading.Event(),threading.Event(),[])
            return {"armed":True}
        if op in ("flow-wait","flow-resume"):
            key=(body["operation"],body["kind"])
            gate=self.barriers[key]
            if op=="flow-wait":
                return {"inside":gate[0].is_set(),"operations":list(gate[2])}
            gate[1].set()
            with self.barrier_lock:
                del self.barriers[key]
            return {"resumed":True}
        if op=="flow-revoke":
            return self.directory.apply(body["actor"],"revoke",body["target"],"",str(uuid.uuid4()))["receipt"]
        if op=="flow-state":
            with closing(self.items.connect()) as db:
                def records(sql):
                    cur=db.execute(sql)
                    return [dict(zip([c[0] for c in cur.description],r)) for r in cur]
                return {"order":records("SELECT * FROM registry.protection_order ORDER BY position"),
                    "devices":records("SELECT id,state FROM registry.devices ORDER BY rowid"),
                    "events":records("SELECT seq,event_id,kind,actor,target FROM registry.events ORDER BY seq"),
                    "versions":records("SELECT item_id,version,device,operation_id,sha256 FROM item_versions ORDER BY rowid"),
                    "completed":records("SELECT request,event FROM delivery_completions ORDER BY rowid")}
        return super().admin(op,body)


if __name__=="__main__":
    rt.serve(Controlled,Handler)
