"""Versioned file API on the same retained gateway as the SP07 device enrollment."""
import importlib.util
import os
import re
import sys

spec=importlib.util.spec_from_file_location("chrome_devices","/devices/service.py")
devices=importlib.util.module_from_spec(spec)
spec.loader.exec_module(devices)
sys.path.insert(0,"/versioned-files")
from file_server import FileApplicationMixin, FileRoute


class Application(FileApplicationMixin,devices.Application):
    pass


class Handler(FileRoute,devices.Handler):
    def allowed_file_origin(self, origin):
        return super().allowed_file_origin(origin) or origin==os.environ["KG_FILE_EXTENSION"]


def serve(handler=Handler):
    if not re.fullmatch(r"chrome-extension://[a-p]{32}",os.environ["KG_FILE_EXTENSION"]):
        raise ValueError("pin an installed extension")
    with devices.retained.fence.lease():
        devices.retained.fence.check_source()
        devices.rt.serve(Application,handler)


if __name__=="__main__":
    serve()
