"""CI only: the Android end-to-end test's switch for a `fresh` rootcard instance ([RC-5]).

Usage: ROOTCARD_PASSWORD=... python3 e2e-fresh.py <rootcard key tool> <card file> <rootcard host>

Listens on 127.0.0.1:8797 (adb reverse makes it 127.0.0.1 on the emulator). A POST to /fresh runs
`rootcard fresh` for the test identity and answers 200, or 500 with the tool's error output.
"""

import http.server
import subprocess
import sys

TOOL, CARD, HOST = sys.argv[1:4]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/fresh":
            self.send_response(404)
            self.end_headers()
            return
        run = subprocess.run(
            [TOOL, "fresh", "--card", CARD, "--host", HOST],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        body = (run.stderr or run.stdout).encode()
        self.send_response(200 if run.returncode == 0 else 500)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


http.server.HTTPServer(("127.0.0.1", 8797), Handler).serve_forever()
