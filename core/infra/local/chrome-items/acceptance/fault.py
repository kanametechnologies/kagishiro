"""Only mounted in an acceptance project. Drop one real committed PUT acknowledgement."""
import importlib.util
from pathlib import Path
import socket

spec=importlib.util.spec_from_file_location("item_backend","/chrome-items/server.py")
item_backend=importlib.util.module_from_spec(spec)
spec.loader.exec_module(item_backend)


class Interrupted(item_backend.Handler):
    def send(self,status,value,**options):
        marker=Path("/tmp/test-drop-item-reply")
        if status==200 and self.command=="PUT" and self.path.startswith("/items/") and marker.exists():
            marker.unlink()
            self.close_connection=True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        return super().send(status,value,**options)


if __name__=="__main__":
    with item_backend.devices.retained.fence.lease():
        item_backend.devices.retained.fence.check_source()
        item_backend.rt.serve(item_backend.devices.Application,Interrupted)
