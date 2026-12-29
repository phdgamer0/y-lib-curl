# Local test server for the Curl tests: 127.0.0.1 only, port chosen by the system, printed as "PORT n".
# usage: python3 -I server.py [cert.pem key.pem]   (with a certificate it speaks HTTPS)
import gzip, hashlib, ssl, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def body_in(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def send(self, status, body=b"", ctype="text/plain; charset=utf-8", extra=()):
        self.send_response(status)
        if status in (204, 304):
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        data = self.body_in()
        path, _, query = self.path.partition("?")
        if path == "/echo":
            h = self.headers
            lines = ["method=" + self.command, "path=" + self.path, "content-type=" + (h.get("Content-Type") or ""), "x-test=" + (h.get("X-Test") or ""), "x-other=" + (h.get("X-Other") or ""), "auth=" + (h.get("Authorization") or ""), "ua=" + (h.get("User-Agent") or ""), "accept-encoding=" + ("yes" if h.get("Accept-Encoding") else "no"), "length=" + str(len(data)), "body=" + data.decode("latin-1")]
            self.send(200, "\n".join(lines).encode("utf-8"), extra=[("X-Reply", "one")])
        elif path.startswith("/status/"):
            self.send(int(path[8:]), ("status " + path[8:]).encode())
        elif path.startswith("/redirect/"):
            n = int(path[10:])
            if n > 0:
                self.send(302, b"", extra=[("Location", "/redirect/%d" % (n - 1))])
            else:
                self.send(200, b"landed")
        elif path == "/redirect-307":
            self.send(307, b"", extra=[("Location", "/echo")])
        elif path == "/redirect-file":
            self.send(302, b"", extra=[("Location", "file:///etc/hostname")])
        elif path == "/slow":
            time.sleep(float(query.split("=")[1]))
            self.send(200, b"late")
        elif path == "/big":
            self.send(200, b"x" * int(query.split("=")[1]), ctype="application/octet-stream")
        elif path == "/gzip":
            raw = b"compressed on the wire " * 100
            if "gzip" in (self.headers.get("Accept-Encoding") or ""):
                self.send(200, gzip.compress(raw), extra=[("Content-Encoding", "gzip")])
            else:
                self.send(200, raw)
        elif path == "/gzipbomb":
            self.send(200, gzip.compress(b"a" * 5_000_000), extra=[("Content-Encoding", "gzip")])
        elif path == "/cookie/set":
            self.send(200, b"set", extra=[("Set-Cookie", "sid=abc123; Path=/")])
        elif path == "/cookie/show":
            self.send(200, ("cookie=" + (self.headers.get("Cookie") or "")).encode())
        elif path == "/basic":
            if self.headers.get("Authorization") == "Basic dXNlcjpwYXNz":
                self.send(200, b"welcome")
            else:
                self.send(401, b"no", extra=[("WWW-Authenticate", 'Basic realm="t"')])
        elif path == "/bearer":
            self.send(200 if self.headers.get("Authorization") == "Bearer tok123" else 401, b"bearer")
        elif path == "/multi":
            self.send_response(200)
            for k, v in (("X-Dup", "a"), ("X-Dup", "b"), ("Set-Cookie", "one=1"), ("Set-Cookie", "two=2"), ("Content-Length", "2")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b"ok")
        elif path == "/utf8":
            self.send(200, "héllo wörld".encode("utf-8"))
        elif path == "/badutf8":
            self.send(200, b"abc\xff\xfe")
        elif path == "/binary":
            self.send(200, bytes(range(256)), ctype="application/octet-stream")
        elif path.startswith("/upload/"):
            self.send(200, ("size=%d sha256=%s method=%s ct=%s" % (len(data), hashlib.sha256(data).hexdigest(), self.command, self.headers.get("Content-Type"))).encode())
        elif path == "/multipart":
            ct = self.headers.get("Content-Type") or ""
            self.send(200, ("ct=" + ct.split(";")[0] + "\n").encode() + data)
        elif path.startswith("/file/"):
            n = int(path[6:])
            self.send(200, bytes((i * 7) % 251 for i in range(n)), ctype="application/octet-stream")
        elif path == "/close":
            self.send(200, b"bye", extra=[("Connection", "close")])
        else:
            self.send(404, b"not found")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = handle_any


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
srv.daemon_threads = True
if len(sys.argv) == 3:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[1], sys.argv[2])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("PORT %d" % srv.server_address[1], flush=True)
srv.serve_forever()
