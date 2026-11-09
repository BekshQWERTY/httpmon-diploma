#!/usr/bin/env python3
"""Тестовое веб-приложение стенда «shop.lab».

Небольшой интернет-магазин без внешних зависимостей. Он нужен только для того,
чтобы генерировать реалистичный HTTP-трафик с разными кодами ответа:
200/201/304 для обычной работы, 401 при неверном пароле, 403 для /admin,
404 для несуществующих путей, 500 при «SQL-ошибке» в поиске.

Уязвимость поиска имитируется: настоящей БД нет, приложение просто отвечает 500,
если в параметре q встречается кавычка или UNION.
"""
import hashlib
import json
import re
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PRODUCTS = [
    {"id": i, "name": f"{kind} {i}", "price": 490 + (i * 137) % 9000}
    for i, kind in enumerate(
        ["Наушники", "Клавиатура", "Мышь", "Монитор", "Колонка", "Кабель", "Зарядка", "Чехол"] * 25, start=1
    )
]
USERS = {"admin@shop.lab": "S3cure-Pass!", "user@shop.lab": "qwerty123"}
SQL_ERROR = re.compile(r"'|\bunion\b", re.IGNORECASE)

INDEX_HTML = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>shop.lab</title>
<link rel="stylesheet" href="/static/app.css"></head>
<body><h1>shop.lab</h1><p>Тестовый магазин экспериментального стенда.</p>
<script src="/static/app.js"></script></body></html>
"""
STATIC = {
    "/static/app.css": ("text/css; charset=utf-8", "body{font-family:sans-serif;margin:40px}" * 40),
    "/static/app.js": ("application/javascript; charset=utf-8", "console.log('shop.lab');\n" * 200),
}
NOT_FOUND_HTML = "<!doctype html><title>404</title><h1>Not Found</h1>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "shop.lab/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # журнал доступа ведёт Zeek, не приложение
        pass

    def _send(self, code, body=b"", ctype="application/json; charset=utf-8", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        if code in (204, 304):
            self.end_headers()
            return
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self):
        self._route("GET")

    def do_HEAD(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PUT(self):
        self._read_body()
        self._send(405, {"error": "method not allowed"})

    do_DELETE = do_PUT

    def _route(self, method):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        body = self._read_body() if method == "POST" else b""

        if path == "/" and method == "GET":
            return self._send(200, INDEX_HTML, "text/html; charset=utf-8")

        if path in STATIC and method == "GET":
            ctype, content = STATIC[path]
            etag = '"' + hashlib.md5(content.encode()).hexdigest()[:12] + '"'
            if self.headers.get("If-None-Match") == etag:
                return self._send(304, headers={"ETag": etag}, ctype=ctype)
            return self._send(200, content, ctype, {"ETag": etag})

        if path == "/api/health":
            return self._send(200, {"status": "ok"})

        if path == "/api/products" and method == "GET":
            page = query.get("page", ["1"])[0]
            page = int(page) if page.isdigit() and int(page) > 0 else 1
            return self._send(200, {"page": page, "items": PRODUCTS[(page - 1) * 20: page * 20]})

        match = re.fullmatch(r"/api/products/(\d+)", path)
        if match and method == "GET":
            pid = int(match.group(1))
            if 1 <= pid <= len(PRODUCTS):
                return self._send(200, PRODUCTS[pid - 1])
            return self._send(404, {"error": "product not found"})

        if path == "/api/search" and method == "GET":
            q = query.get("q", [""])[0]
            if SQL_ERROR.search(q):
                return self._send(500, {"error": "database error"})
            found = [p for p in PRODUCTS if q.lower() in p["name"].lower()][:20]
            return self._send(200, {"q": q, "items": found})

        if path == "/api/login":
            if method != "POST":
                return self._send(405, {"error": "method not allowed"})
            try:
                data = json.loads(body or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "bad json"})
            if isinstance(data, dict) and USERS.get(data.get("email")) == data.get("password"):
                return self._send(200, {"token": secrets.token_hex(16)})
            return self._send(401, {"error": "invalid credentials"})

        if path == "/api/cart":
            if method == "POST":
                return self._send(201, {"status": "added"})
            return self._send(200, {"items": [PRODUCTS[0], PRODUCTS[7]]})

        if path == "/api/orders" and method == "GET":
            return self._send(200, {"items": []})

        if path == "/api/profile" and method == "GET":
            if not self.headers.get("Authorization"):
                return self._send(401, {"error": "auth required"})
            return self._send(200, {"email": "user@shop.lab"})

        if path == "/admin" or path.startswith("/admin/"):
            return self._send(403, {"error": "forbidden"})

        return self._send(404, NOT_FOUND_HTML, "text/html; charset=utf-8")


if __name__ == "__main__":
    print("shop.lab слушает порт 80", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
