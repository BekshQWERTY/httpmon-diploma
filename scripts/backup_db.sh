#!/usr/bin/env bash
# Резервная копия базы HTTP-монитора (pg_dump, сжатый формат custom).
# Хранит последние KEEP копий (по умолчанию 14), старые удаляет.
#
#   scripts/backup_db.sh                 # копия в data/backups/
#   KEEP=30 scripts/backup_db.sh
#
# Ежедневная копия в 03:00 — строка для crontab -e:
#   0 3 * * * cd "/путь/к/проекту" && scripts/backup_db.sh >> data/backups/backup.log 2>&1
set -euo pipefail
cd "$(dirname "$0")/.."
keep="${KEEP:-14}"
mkdir -p data/backups
file="data/backups/httpmon-$(date +%Y%m%d-%H%M%S).dump"
trap 'rm -f "$file.part"' ERR
docker compose exec -T db pg_dump -U httpmon -d httpmon --format=custom > "$file.part"
mv "$file.part" "$file"
chmod 600 "$file"
echo "$(date '+%F %T') копия создана: $file ($(du -h "$file" | cut -f1))"
ls -1t data/backups/httpmon-*.dump | tail -n +"$((keep + 1))" | xargs -r rm -f --
