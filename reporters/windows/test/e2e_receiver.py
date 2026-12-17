#!/usr/bin/env python3
"""The receiver of the Windows end-to-end run (e2e.ps1): stores every post
under DIR as <n>-<endpoint>.json and answers it as kvakk stores it. Listens on
127.0.0.1 on a free port, written to DIR/port once it listens. Runs until
killed. Never deployed; kvakk's own contract checks are kvakk's tests.

Usage: e2e_receiver.py DIR
"""

import http.server
import json
import os
import sys
import threading

DIR = sys.argv[1]
LOCK = threading.Lock()
COUNT = [0]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        endpoint = self.path.removeprefix("/v1/")
        with LOCK:
            COUNT[0] += 1
            n = COUNT[0]
        with open(os.path.join(DIR, f"{n:04d}-{endpoint}.json"), "wb") as f:
            f.write(data)
        body = {"ok": True, "id": json.loads(data)["id"]}
        if endpoint == "heartbeat":
            body.update(health="ok", problems=[], mail_open=[])
        else:
            body.update(new=1, known=0)
        answer = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(os.path.join(DIR, "port.new"), "w") as f:
    f.write(str(server.server_address[1]))
os.replace(os.path.join(DIR, "port.new"), os.path.join(DIR, "port"))
server.serve_forever()
