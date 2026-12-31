#!/usr/bin/env python3
"""Мок-стенд Kavery для проверки UI без Windows:
- панель (panel.html + /admin/state, /admin/log) на 127.0.0.1:7080;
- узел n2 (static/ + /api/* заглушки) на 127.0.0.1:7002.
Запуск: python3 scripts/mock_stand.py   (работает, пока жив процесс)
"""
import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

STATIC = os.path.join(os.path.dirname(__file__), "..", "static")

# secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def emod(a, m=P):
    r = a % m
    return r if r >= 0 else r + m

def pt_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    if p1[0] == p2[0] and emod(p1[1] + p2[1]) == 0: return None
    if p1 == p2: lam = emod(3 * p1[0] * p1[0]) * pow(2 * p1[1], P - 2, P) % P
    else: lam = emod(p2[1] - p1[1]) * pow(emod(p2[0] - p1[0]), P - 2, P) % P
    x = emod(lam * lam - p1[0] - p2[0])
    y = emod(lam * (p1[0] - x) - p1[1])
    return (x, y)

def pt_mul(k, p=G):
    acc, add = None, p
    while k:
        if k & 1: acc = pt_add(acc, add)
        add = pt_add(add, add)
        k >>= 1
    return acc

def addr_of_pub(pub):
    h = hashlib.sha256(bytes.fromhex(pub)).digest()
    return "0x" + h[12:].hex()

ME_PRIV = 0x18AC3E7D0B2E0B1F9E0F6D4A2C5B7E8D9F0A1B2C3D4E5F60718293A4B5C6D7E8
ME_PUB_PT = pt_mul(ME_PRIV)
ME_PUB = "04" + format(ME_PUB_PT[0], "064x") + format(ME_PUB_PT[1], "064x")
ME_ADDR = addr_of_pub(ME_PUB)

FRIEND_PRIV = 0x2C9F3A1B7D6E5C4F8A0B9D8E7F6A5B4C3D2E1F0A9B8C7D6E5F4A3B2C1D0E9F8A
FRIEND_PT = pt_mul(FRIEND_PRIV)
FRIEND_PUB = "04" + format(FRIEND_PT[0], "064x") + format(FRIEND_PT[1], "064x")
FRIEND_ADDR = addr_of_pub(FRIEND_PUB)

VALIDATORS = [ME_ADDR]

def node_stats():
    return {"height": 42, "peers": [], "role": "validator",
            "validators": VALIDATORS, "validators_total": 10, "validators_online": 1,
            "tail": "0000abc"}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _file(self, path):
        full = os.path.normpath(os.path.join(STATIC, path))
        if not full.startswith(os.path.normpath(STATIC)) or not os.path.isfile(full):
            self._send(404, "not found", "text/plain")
            return
        ext = os.path.splitext(full)[1]
        ctype = {".html": "text/html; charset=utf-8", ".png": "image/png"}.get(ext, "text/plain")
        with open(full, "rb") as f:
            self._send(200, f.read(), ctype)

    def do_GET(self):
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        if path == "/panel" or (self.server.kind == "panel" and path == "/"):
            # панель на том же origin, что и узел — iframe same-origin (для тестов DOM);
            # мок-панель :7080, как реальный супервизор, отдаёт panel.html на "/"
            self._file("panel.html")
            return
        if self.server.kind == "panel" or path.startswith("/admin"):
            if path == "/admin/state":
                self._send(200, json.dumps({
                    "version": "1.5.2", "serverip": "203.0.113.10",
                    "nodes": [
                        {"name": "n1", "alive": True, "api_port": 7000, "role": "server",
                         "stats": {"height": 42, "role": "validator", "validators_total": 10}},
                        {"name": "n2", "alive": True, "api_port": 7002, "role": "extra",
                         "stats": {"height": 42, "role": "validator", "validators_total": 10}},
                        {"name": "user", "alive": True, "api_port": 9000, "role": "",
                         "stats": {"height": 42, "validators_total": 10}},
                    ],
                    "tasks": [],
                }))
            elif path == "/admin/log":
                self._send(200, json.dumps({"lines": ["[n] узел работает", "[api] http://127.0.0.1:7002"], "cursor": 2}))
            elif path == "/admin/task_log":
                self._send(200, json.dumps({"lines": [], "cursor": 0}))
            elif self.server.kind == "panel":
                self._send(404, json.dumps({"error": "нет такого маршрута панели"}))
            return
        # узел
        if path in ("/", "/explorer"):
            self._file("explorer.html")
        elif path == "/wallet":
            self._file("wallet.html")
        elif path == "/info":
            self._file("info.html")
        elif path == "/charts":
            self._file("charts.html")
        elif path == "/balances":
            self._file("balances.html")
        elif path == "/download":
            self._file("download.html")
        elif path == "/api/stats":
            self._send(200, json.dumps(node_stats()))
        elif path == "/api/balances":
            self._send(200, json.dumps({ME_ADDR: {"balance": 12345000000}}))
        elif path == "/api/chain":
            self._send(200, json.dumps({"blocks": []}))
        elif path.startswith("/api/pubkey/"):
            addr = path.split("/")[3].lower()
            if addr in (ME_ADDR, FRIEND_ADDR):
                pk = ME_PUB if addr == ME_ADDR else FRIEND_PUB
                self._send(200, json.dumps({"addr": addr, "pubkey": pk}))
            else:
                self._send(404, json.dumps({"error": "публичный ключ адреса неизвестен: этот адрес ещё не подписывал ни одной транзакции в цепи — написать ему пока нельзя"}))
        elif path.startswith("/api/nonce/"):
            self._send(200, json.dumps({"nonce": 3}))
        elif path.startswith("/api/chat/"):
            self._send(200, json.dumps({"confirmed": [], "height": 42, "pending": []}))
        else:
            self._send(404, json.dumps({"error": "нет такого маршрута"}))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._send(200, json.dumps({"id": "aa" * 32}))

def serve(kind, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.kind = kind
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

if __name__ == "__main__":
    p = serve("panel", 7080)
    n = serve("node", 7002)
    print("mock panel http://127.0.0.1:7080  node http://127.0.0.1:7002  (Ctrl+C — стоп)")
    print("мой адрес:", ME_ADDR, " собеседник:", FRIEND_ADDR)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
