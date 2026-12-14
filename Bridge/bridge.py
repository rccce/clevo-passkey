#!/usr/bin/env python3
"""Temporary, loopback-only Clevo lab matcher. No stored keys or scores."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import secrets
import sys
import time

PORT = 41978
TOKEN = re.compile(r"[0-9a-f]{64}", re.ASCII)
LIFETIME = 300

def mac(key, domain, nonce, binding, flag=b""):
    return hmac.digest(key, domain + nonce + binding + flag, "sha256").hex()

class Service(HTTPServer):
    def __init__(self, gate, key, port=PORT):
        super().__init__(("127.0.0.1", port), Handler)
        self.gate = gate
        self.key = key
        self.used = set()
        self.deadline = time.monotonic() + LIFETIME
        self.timeout = 0.5

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(3)
        return conn, addr

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body=None):
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def do_POST(self):
        s = self.server
        if (self.path != "/verify" or self.headers.get("Origin") is not None or
                self.headers.get("Transfer-Encoding") is not None or
                self.headers.get("Host") != f"127.0.0.1:{s.server_port}" or
                self.headers.get("Content-Type") != "application/json"):
            return self.reply(403)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 512:
                return self.reply(400)
            obj = json.loads(self.rfile.read(length))
            if (type(obj) is not dict or set(obj) != {"nonce", "binding", "mac"} or
                    any(type(v) is not str or not TOKEN.fullmatch(v) for v in obj.values())):
                return self.reply(400)
        except (ValueError, OSError):
            return self.reply(400)
        nonce, binding = (bytes.fromhex(obj[n]) for n in ("nonce", "binding"))
        want = mac(s.key, b"clevo-request-v1\0", nonce, binding)
        if not hmac.compare_digest(want, obj["mac"]):
            return self.reply(403)
        if time.monotonic() >= s.deadline or len(s.used) >= 4 or nonce in s.used:
            return self.reply(409)
        s.used.add(nonce)  # consume before touching USB, even if the scan fails
        result = False
        try:
            result = s.gate() is True and time.monotonic() < s.deadline
        except Exception as exc:
            print(f"读头本次未通过（{type(exc).__name__}）。", file=sys.stderr)
        self.reply(200, {"ok":result, "mac":mac(s.key, b"clevo-response-v1\0", nonce, binding,
                                               bytes([int(result)]))})

def main():
    if sys.platform != "darwin" or not sys.stdin.isatty():
        sys.exit("请在连接读头的本机 macOS 终端运行。")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, default=Path.home()/"Downloads"/"clevo0078-macos-local")
    parser.add_argument("--vendor", type=Path, default=Path.home()/"Downloads"/"clevo-0078-vendor.cab")
    args = parser.parse_args()
    from clevo_match import hardware_gate

    def gate():
        if input("收到 localhost Passkey 测试请求。确认刚在 Clevo 窗口点了验证？输入 yes：") != "yes":
            return False
        return hardware_gate(args.reader, args.vendor)

    key = secrets.token_bytes(32)
    try:
        with Service(gate, key) as service:
            print("只在 Clevo 测试扩展窗口填这个临时配对码，不要贴到网页或发到聊天：", flush=True)
            print(key.hex(), flush=True)
            print("此码五分钟内有效，最多四次尝试。Ctrl-C 可停止。", flush=True)
            while time.monotonic() < service.deadline and len(service.used) < 4:
                service.handle_request()
    except KeyboardInterrupt:
        pass
    except (OSError, EOFError) as exc:
        sys.exit(f"桥接已停止（{type(exc).__name__}）。")

if __name__ == "__main__":
    main()
