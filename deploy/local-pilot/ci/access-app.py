# Local pilot only: the "internal app" behind the access gateway
# (decision 14). HTTP on 8080 answers a fixed marker; TCP 7000 echoes.
import http.server
import socketserver
import threading

MARKER = "SIQ-INTERNAL-APP-OK"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"{MARKER} {self.path}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("http", self.client_address[0], fmt % args, flush=True)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        print("echo from", self.client_address[0], flush=True)
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


threading.Thread(target=TCP(("0.0.0.0", 7000), Echo).serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
