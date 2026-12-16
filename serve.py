"""Serves web/ on 127.0.0.1 with caching off, so edits show on reload."""
import functools
import http.server
import pathlib
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8787
WEB = pathlib.Path(__file__).resolve().parent / "web"


class NoCacheHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


handler = functools.partial(NoCacheHandler, directory=str(WEB))
with http.server.ThreadingHTTPServer(("127.0.0.1", PORT), handler) as httpd:
    print(f"Serving {WEB} at http://127.0.0.1:{PORT}", flush=True)
    httpd.serve_forever()
