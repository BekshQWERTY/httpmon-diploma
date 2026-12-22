#!/usr/bin/env bash
# Данные для демо-версии интерфейса (статический сайт без сервера, например на Render).
# Берёт всё из текущей базы стенда и пишет frontend/public/demo/data.json.
# Нужна только запущенная база: docker compose up -d db
#
#   scripts/export_demo.sh
#
# Демо-сборка интерфейса: cd frontend && VITE_DEMO=1 npm run build
set -euo pipefail
cd "$(dirname "$0")/.."
out=frontend/public/demo/data.json
mkdir -p "$(dirname "$out")"
trap 'rm -f "$out.part"' ERR
# Код выгрузки берётся из рабочей папки (а не из собранного образа), поэтому пересобирать api не нужно
docker compose run --rm --no-deps -T -v "$PWD/backend/app:/app/app:ro" api python -m app.demo_export > "$out.part"
mv "$out.part" "$out"
echo "готово: $out ($(du -h "$out" | cut -f1))"
