#!/usr/bin/env python3
"""Имитация обычного пользователя магазина shop.lab (нормальный трафик стенда).

Один процесс — один пользователь: свой IP-адрес (контейнер в сети стенда), свой браузер,
сеансы просмотра с паузами на чтение и перерывы между сеансами. Запросы идут через настоящий
магазин, их записывает Zeek, поэтому в мониторе это обычные события сенсора zeek-lab-01.

Атак здесь нет: только каталог, карточки товаров, поиск, корзина, вход и заказы.
Изредка пользователь ошибается в пароле или открывает удалённый товар — как в жизни.

Запуск — scripts/normal_traffic.sh. Только стандартная библиотека Python.
"""
import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

BASE = os.environ.get("SHOP_URL", "http://shop.lab")
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
]
WORDS = ["наушники", "клавиатура", "мышь", "монитор", "колонка", "кабель", "зарядка", "чехол", "usb", "hdmi"]
ACCOUNT = ("user@shop.lab", "qwerty123")
PRODUCT_COUNT = 200


class User:
    def __init__(self, seed: int):
        self.rnd = random.Random(seed)
        self.ua = BROWSERS[seed % len(BROWSERS)]
        self.etags: dict[str, str] = {}
        self.token: str | None = None
        self.favicon_tried = False
        self.stats: Counter = Counter()

    # --- HTTP -----------------------------------------------------------------
    def request(self, path: str, method: str = "GET", body: dict | None = None, static: bool = False) -> dict | None:
        headers = {
            "User-Agent": self.ua,
            "Accept": "text/html,*/*;q=0.8" if path == "/" else "*/*",
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.6",
        }
        if path != "/":
            headers["Referer"] = BASE + "/"
        if static and path in self.etags:
            headers["If-None-Match"] = self.etags[path]
        if self.token and path.startswith("/api/") and path != "/api/login":
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.stats[resp.status] += 1
                if static and resp.headers.get("ETag"):
                    self.etags[path] = resp.headers["ETag"]
                raw = resp.read()
                if resp.headers.get("Content-Type", "").startswith("application/json"):
                    return json.loads(raw or b"null")
        except urllib.error.HTTPError as err:
            self.stats[err.code] += 1
            err.read()
        except (urllib.error.URLError, TimeoutError, OSError):
            self.stats["сеть"] += 1
        return None

    def think(self, low: float = 2, mean: float = 7, high: float = 40) -> None:
        time.sleep(min(high, max(low, self.rnd.expovariate(1 / mean))))

    # --- действия на сайте ------------------------------------------------------
    def home(self) -> None:
        self.request("/")
        self.request("/static/app.css", static=True)
        self.request("/static/app.js", static=True)
        if not self.favicon_tried:  # браузер спрашивает значок один раз и запоминает, что его нет
            self.favicon_tried = True
            self.request("/favicon.ico")

    def catalog(self) -> None:
        self.request(f"/api/products?page={self.rnd.choice([1, 1, 1, 2, 2, 3, 4, 5, 6, 8, 10])}")

    def product(self) -> None:
        if self.rnd.random() < 0.02:  # старая ссылка на удалённый товар
            self.request(f"/api/products/{self.rnd.randint(PRODUCT_COUNT + 1, PRODUCT_COUNT + 60)}")
        else:
            self.request(f"/api/products/{self.rnd.randint(1, PRODUCT_COUNT)}")

    def search(self) -> None:
        self.request("/api/search?q=" + urllib.parse.quote(self.rnd.choice(WORDS)))

    def cart(self) -> None:
        if self.rnd.random() < 0.6:
            self.request("/api/cart", "POST", {"product_id": self.rnd.randint(1, PRODUCT_COUNT), "qty": 1})
        self.request("/api/cart")

    def login(self) -> None:
        email, password = ACCOUNT
        if self.rnd.random() < 0.08:  # опечатка в пароле, потом верный ввод
            self.request("/api/login", "POST", {"email": email, "password": password[:-1]})
            self.think(3, 5, 10)
        answer = self.request("/api/login", "POST", {"email": email, "password": password})
        if isinstance(answer, dict):
            self.token = answer.get("token")
            self.request("/api/profile")

    def orders(self) -> None:
        if self.token:
            self.request("/api/orders")
        else:
            self.login()

    def session(self) -> None:
        self.home()
        steps = self.rnd.randint(4, 30)
        actions = [self.catalog, self.product, self.search, self.cart, self.orders, self.home]
        weights = [30, 35, 15, 10, 4, 6]
        for _ in range(steps):
            self.think()
            self.rnd.choices(actions, weights)[0]()
        if self.rnd.random() < 0.3:
            self.token = None  # вышел из аккаунта или закрыл вкладку


def main() -> None:
    parser = argparse.ArgumentParser(description="Обычный пользователь магазина shop.lab")
    parser.add_argument("--minutes", type=float, default=0, help="сколько минут работать (0 — до остановки)")
    parser.add_argument("--seed", type=int, default=int(os.environ.get("USER_SEED", "1")))
    args = parser.parse_args()

    user = User(args.seed)
    deadline = time.monotonic() + args.minutes * 60 if args.minutes > 0 else None
    last_report = time.monotonic()
    time.sleep(user.rnd.uniform(0, 30))  # пользователи приходят не одновременно
    while deadline is None or time.monotonic() < deadline:
        user.session()
        if time.monotonic() - last_report > 600:
            print("ответы:", dict(user.stats), flush=True)
            last_report = time.monotonic()
        user.think(30, 180, 600)  # перерыв между сеансами
    print("готово, ответы:", dict(user.stats), flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
