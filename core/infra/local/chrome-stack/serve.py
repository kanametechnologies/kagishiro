"""Serve the management, device, item and file routes on the same retained Vault."""
import os
import sys

sys.path.insert(0, "/management-ui")
import server_ui

metadata = server_ui.entry("item_metadata", "/chrome-items/server.py")
sys.path.insert(0, "/versioned-files")
from file_server import FileApplicationMixin, FileRoute


class Application(FileApplicationMixin, server_ui.Application):
    pass


class Handler(FileRoute, metadata.ItemMetadata, server_ui.Handler):
    def allowed_file_origin(self, origin):
        return super().allowed_file_origin(origin) or origin == os.environ["KG_FILE_EXTENSION"]

    # The HTTP base class binds verbs directly to its original dispatch method.
    do_GET = do_POST = do_PUT = FileRoute.dispatch


if __name__ == "__main__":
    server_ui.management.serve(Application, Handler)
