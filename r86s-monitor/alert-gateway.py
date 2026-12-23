#!/usr/bin/python3
"""WireGuard-only HTTPS gateway for the three Vigil alert management operations."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, result):
        body = json.dumps(result, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if ipaddress.ip_address(self.client_address[0]) not in self.server.subnet:
            self.reply(403, {"error": "请先连接 WireGuard"})
            return
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), self.server.authorization):
            self.reply(401, {"error": "告警管理令牌无效"})
            return
        route = re.fullmatch(r"/api/v1/alerts/(status|configure|test)", self.path)
        if route is None:
            self.reply(404, {"error": "找不到告警操作"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 8192:
                raise ValueError()
            data = self.rfile.read(length)
            if len(data) != length or (route[1] == "configure" and not isinstance(json.loads(data), dict)):
                raise ValueError()
        except (ValueError, OSError):
            self.reply(400, {"error": "告警设置格式无效"})
            return
        try:
            response = subprocess.run(
                ["/usr/bin/ssh", "-F", self.server.ssh_config, "r86s-alerts-aws", route[1]],
                input=data, capture_output=True, timeout=30,
            )
            if len(response.stdout) > 16000:
                raise ValueError()
            result = json.loads(response.stdout)
            if not isinstance(result, dict):
                raise ValueError()
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.reply(502, {"error": "无法访问 AWS 告警服务"})
            return
        self.reply(200 if response.returncode == 0 else 502, result)


def main():
    parser = argparse.ArgumentParser()
    for arg in ("listen", "subnet", "interface", "certificate", "key", "token-file", "ssh-config"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--port", type=int, default=8789)
    args = parser.parse_args()
    address = ipaddress.IPv4Address(args.listen)
    subnet = ipaddress.IPv4Network(args.subnet)
    token = Path(args.token_file).read_text().strip()
    if address not in subnet or not address.is_private or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        parser.error("expected a WireGuard private IPv4 address and a separate management token")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.certificate, args.key)
    with HTTPServer((args.listen, args.port), Handler, bind_and_activate=False) as server:
        server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, args.interface.encode() + b"\0")
        server.authorization = ("Bearer " + token).encode()
        server.ssh_config = args.ssh_config
        server.subnet = subnet
        server.server_bind()
        server.server_activate()
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        # Bound slow client reads and the TLS handshake.
        original_accept = server.get_request
        def accept():
            connection, peer = original_accept()
            connection.settimeout(8)
            return connection, peer
        server.get_request = accept
        server.serve_forever()


if __name__ == "__main__":
    main()
