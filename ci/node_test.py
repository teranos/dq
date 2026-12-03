"""「[Opus 5.5] Runs dq against a stand-in node on this machine, with a key of its own.」

「[Opus 5.5] The node spends a signature once and is one origin, as a node does. It does not check the signature itself.」
"""
import base64
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading

DQ = os.path.abspath(sys.argv[1])
spent = set()


class Node(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, kind, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        scheme, _, jwt = self.headers.get("Authorization", "").partition(" ")
        if scheme != "Signed" or self.path != "/mcp":
            return self.answer(401, "text/plain", "no session")
        part = jwt.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        if claims["aud"] != [ORIGIN]:
            return self.answer(401, "text/plain", "for another node")
        if claims["jti"] in spent:
            return self.answer(401, "text/plain", "already presented")
        spent.add(claims["jti"])
        asked = request["params"]
        out = {"jsonrpc": "2.0", "id": request["id"]}
        if request["method"] == "tools/list":
            if "cursor" not in asked:
                out["result"] = {"nextCursor": "2", "tools": [{"name": "a_one", "description": "First.", "inputSchema": {
                    "properties": {"x": {}, "y": {}}, "required": ["x"]}}]}
            else:
                out["result"] = {"tools": [{"name": "b_two"}]}
            return self.answer(200, "application/json", "\t" + json.dumps(out))
        if asked["name"] == "a_one":
            out["result"] = {"content": [], "structuredContent": asked["arguments"]}
        else:
            out["error"] = {"code": -32602, "message": "unknown tool"}
        self.answer(200, "text/event-stream", ": hello\r\n\r\nevent: message\r\ndata: " + json.dumps(out) + "\r\n\r\n")


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
URL = "http://127.0.0.1:%d" % server.server_address[1]
ORIGIN = "http://node.example:8770"
threading.Thread(target=server.serve_forever, daemon=True).start()

home = tempfile.mkdtemp()
os.mkdir(home + "/.qntx", 0o700)
fd = os.open(home + "/.qntx/key", os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, os.urandom(32).hex().encode() + b"\n")
os.close(fd)


def dq(*args, audience=ORIGIN, home=home):
    env = dict(os.environ, HOME=home, DQ_NODE=URL, DQ_AUDIENCE=audience)
    r = subprocess.run([DQ, *args], env=env, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout, r.stderr


def check(what, got, want):
    if got != want:
        sys.exit("%s: got %r, want %r" % (what, got, want))
    print("ok", what)


check("list", dq("list")[:2], (0, "a_one x= [y=]\n    First.\nb_two\n"))
check("list by name", dq("list", "b_")[:2], (0, "b_two\n"))
code, out, _ = dq("call", "a_one", "x=1", "y:=2")
check("call", (code, json.loads(out)), (0, {"x": "1", "y": 2}))
check("unknown tool", dq("call", "nope")[0], 1)
check("bad JSON", dq("call", "a_one", "x:={")[0], 2)
check("for another node", dq("list", audience="http://other.example")[0], 1)
check("no key", dq("list", home=tempfile.mkdtemp())[0], 1)
check("usage", dq()[0], 2)
os.chmod(home + "/.qntx/key", 0o644)
check("open key", dq("list")[0], 1)
