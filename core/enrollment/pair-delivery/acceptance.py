"""Unix-control-socket-only cutoff and delivery response loss for isolated, disposable projects."""
import socket
from contextlib import closing
from delivery import Delivery, Handler, rt


class Controlled(Delivery):
    drop = None

    def admin(self, op, body):
        if op == "delivery-drop":
            self.drop = body["request"]
            return {"armed": True}
        if op == "delivery-expire":
            self.clock_shift += 120
            return {"offset": self.clock_shift}
        if op == "delivery-state":
            with closing(self.items.connect()) as db:
                def rows(sql):
                    return [list(row) for row in db.execute(sql)]
                return {
                    "offers": rows("SELECT request,approval FROM delivery_offers ORDER BY rowid"),
                    "consumptions": rows("SELECT request,event,at_ns FROM delivery_completions ORDER BY rowid"),
                    "registrations": rows("SELECT signing,recipient,request,active FROM paired_devices ORDER BY rowid"),
                    "deviceEvents": rows("SELECT event_id,actor,target FROM registry.events WHERE kind='paired' ORDER BY seq"),
                    "versions": rows("SELECT item_id,version,device,operation_id,sha256 FROM item_versions ORDER BY rowid"),
                    "directory": rows("SELECT id,name,state FROM registry.devices ORDER BY rowid")}
        return super().admin(op, body)


class Interrupted(Handler):
    def send(self, code, value, **kwargs):
        app = self.server.app
        if self.path == "/pair/delivery-commit" and code == 200 and app.drop:
            with closing(app.items.connect()) as db:
                consumed = db.execute("SELECT event FROM delivery_completions WHERE request=?", (app.drop,)).fetchone()
            if consumed and consumed[0] == value["event"]:
                app.drop = None
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return
        return super().send(code, value, **kwargs)


if __name__ == "__main__":
    rt.serve(Controlled, Interrupted)
