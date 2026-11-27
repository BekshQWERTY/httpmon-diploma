#!/usr/bin/env bash
# Резервная копия базы HTTP-монитора (pg_dump, сжатый формат custom).
# Хранит последние KEEP копий (по умолчанию 14), старые удаляет.
#
#   scripts/backup_db.sh                 # копия в data/backups/
#   KEEP=30 scripts/backup_db.sh
#   MAX_AGE_H=24 scripts/backup_db.sh    # копия, только если последней больше 24 часов
#
# Копия каждую ночь по расписанию: scripts/backup_cron.sh
set -euo pipefail
cd "$(dirname "$0")/.."
keep="${KEEP:-14}"
mkdir -p data/backups
if [[ -n "${MAX_AGE_H:-}" ]] &&
   find data/backups -maxdepth 1 -name 'httpmon-*.dump' -mmin "-$((MAX_AGE_H * 60))" | grep -q .; then
  exit 0  # свежая копия уже есть
fi
file="data/backups/httpmon-$(date +%Y%m%d-%H%M%S).dump"
trap 'rm -f "$file.part"' ERR
docker compose exec -T db pg_dump -U httpmon -d httpmon --format=custom > "$file.part"
mv "$file.part" "$file"
chmod 600 "$file"
echo "$(date '+%F %T') копия создана: $file ($(du -h "$file" | cut -f1))"
ls -1t data/backups/httpmon-*.dump | tail -n +"$((keep + 1))" | xargs -r rm -f --
