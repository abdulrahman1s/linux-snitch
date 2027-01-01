"""Answers "hello" on TCP port 80 and 81, or without an end and slowly for /endless, and returns what comes to UDP port 9000."""

import http.server
import socket
import socketserver
import threading
import time


class Web(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6  # and IPv4
    request_queue_size = 1024


class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        if self.path == "/endless":
            self.end_headers()
            while True:
                self.wfile.write(bytes(10_000))
                time.sleep(0.02)
        self.send_header("Content-Length", "6")
        self.end_headers()
        self.wfile.write(b"hello\n")

    def log_message(self, *_):
        pass


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class Datagrams(socketserver.ThreadingUDPServer):
    address_family = socket.AF_INET6


for port in 80, 81:
    threading.Thread(target=Web(("::", port), Hello).serve_forever).start()
Datagrams(("::", 9000), Echo).serve_forever()
