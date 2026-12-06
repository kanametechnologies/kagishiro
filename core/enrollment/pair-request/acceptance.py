"""Private acceptance controls for response loss and deadline observation."""
import socket
import sys
import uuid
from server import Application, Handler, rt


class Controlled(Application):
    drop_request=None
    def admin(self,op,body):
        if op=="pair-drop":
            self.drop_request=body["request"]
            return {"armed":True}
        if op=="pair-clock":
            self.clock_shift += max(0,min(3600,int(body["advance"])))
            return {"offset":self.clock_shift}
        if op=="approval-revoke-fixture":
            actor=body["actor"]
            return self.directory.apply(actor,"revoke",actor,"",str(uuid.uuid4()))["receipt"]
        return super().admin(op,body)


class Interrupted(Handler):
    def send(self,code,value,**kwargs):
        request=value.get("request") or value.get("binding",{}).get("request") if isinstance(value,dict) else None
        if (self.path in ("/pair/complete","/pair/decide") and code==200 and request
            and self.server.app.drop_request==request):
            self.server.app.drop_request=None
            self.close_connection=True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        return super().send(code,value,**kwargs)


rt.serve(Controlled,Interrupted)
