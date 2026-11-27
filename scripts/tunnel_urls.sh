#!/usr/bin/env bash
# Текущие адреса туннелей Cloudflare: веб-интерфейс и магазин shop.lab.
# Адрес выдаётся при запуске контейнера туннеля и меняется после каждого перезапуска
# (в том числе после перезагрузки компьютера), поэтому перед показом его нужно посмотреть заново.
set -euo pipefail
cd "$(dirname "$0")/.."
url() {
  docker compose --profile tunnel logs --no-log-prefix "$1" 2>/dev/null |
    grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | tail -1 || true
}
not_running='туннель не запущен: docker compose --profile tunnel up -d'
web="$(url tunnel)"
shop="$(url tunnel-shop)"
echo "Веб-интерфейс:  ${web:-$not_running}"
echo "Магазин (shop): ${shop:-$not_running}"
