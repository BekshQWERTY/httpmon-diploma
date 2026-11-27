#!/usr/bin/env bash
# Включает резервное копирование базы по расписанию: каждую ночь в 00:00, хранятся 30 последних
# копий (месяц). Если в 00:00 компьютер был выключен, копия делается через 5 минут после его
# включения, но только когда последней копии больше 24 часов.
# Повторный запуск не создаёт задания второй раз.
#
#   scripts/backup_cron.sh           # включить
#   scripts/backup_cron.sh --off     # выключить
#
# Журнал копирования: data/backups/backup.log
set -euo pipefail
dir="$(cd "$(dirname "$0")/.." && pwd)"
current="$(crontab -l 2>/dev/null | grep -v 'httpmon-backup' || true)"
if [[ "${1:-}" == "--off" ]]; then
  printf '%s\n' "$current" | crontab -
  echo "резервное копирование по расписанию выключено"
  exit 0
fi
run="cd \"$dir\" && KEEP=30"
log=">> data/backups/backup.log 2>&1 # httpmon-backup"
nightly="0 0 * * * $run scripts/backup_db.sh $log"
boot="@reboot sleep 300 && $run MAX_AGE_H=24 scripts/backup_db.sh $log"
{ [[ -n "$current" ]] && printf '%s\n' "$current"; echo "$nightly"; echo "$boot"; } | crontab -
echo "резервная копия базы будет создаваться каждую ночь в 00:00 в data/backups/ (хранятся 30 последних)"
crontab -l | grep 'httpmon-backup'
