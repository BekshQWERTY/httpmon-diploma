#!/usr/bin/env bash
# Восстановление базы из копии, сделанной scripts/backup_db.sh.
# ВНИМАНИЕ: данные базы заменяются данными из копии.
#
#   scripts/restore_db.sh data/backups/httpmon-20261109-150000.dump
#   TARGET_DB=httpmon_test scripts/restore_db.sh --yes копия.dump   # проверить копию на тестовой базе
set -euo pipefail
yes=0
if [[ "${1:-}" == "--yes" ]]; then yes=1; shift; fi
if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "использование: $0 [--yes] файл.dump" >&2
  exit 1
fi
dump="$(realpath "$1")"
target="${TARGET_DB:-httpmon}"
cd "$(dirname "$0")/.."

if [[ $yes -ne 1 ]]; then
  read -r -p "Заменить данные базы «$target» копией $(basename "$dump")? [y/N] " answer
  [[ "$answer" == "y" ]] || { echo "отменено"; exit 1; }
fi

if [[ "$target" == "httpmon" ]]; then
  docker compose stop ingest detector api   # чтобы во время восстановления никто не писал в базу
  trap 'docker compose start ingest detector api' EXIT
fi
docker compose exec -T db pg_restore -U httpmon -d "$target" --clean --if-exists --no-owner --exit-on-error < "$dump"
echo "база «$target» восстановлена из $(basename "$dump")"
