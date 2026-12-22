#!/usr/bin/env bash
# Нормальный трафик стенда: несколько имитированных пользователей магазина shop.lab.
# Каждый пользователь — отдельный контейнер в сети стенда со своим IP-адресом 172.31.250.101…
# Запросы идут через настоящий магазин, их записывает Zeek, загрузчик кладёт их в базу.
#
#   scripts/normal_traffic.sh start [пользователей=8] [минут=480]   # 0 минут — до остановки
#   scripts/normal_traffic.sh status
#   scripts/normal_traffic.sh stop
#
# В отчёте о работе такие данные нужно называть трафиком имитированных пользователей.
set -euo pipefail
cd "$(dirname "$0")/.."
prefix="httpmon-user-"

case "${1:-status}" in
  start)
    users="${2:-8}"; minutes="${3:-480}"
    if (( users < 1 || users > 40 )); then echo "пользователей: от 1 до 40" >&2; exit 1; fi
    docker network inspect httpmon_lab >/dev/null 2>&1 || { echo "стенд не запущен: docker compose up -d" >&2; exit 1; }
    for i in $(seq 1 "$users"); do
      name="$prefix$i"
      docker rm -f "$name" >/dev/null 2>&1 || true
      docker run -d --rm --name "$name" \
        --network httpmon_lab --ip "172.31.250.$((100 + i))" \
        --read-only --cap-drop ALL --security-opt no-new-privileges:true \
        --user 65534:65534 --memory 64m --pids-limit 32 \
        -e PYTHONDONTWRITEBYTECODE=1 -e USER_SEED="$i" \
        -v "$PWD/lab/traffic:/traffic:ro" \
        python:3.12-slim python -u /traffic/normal_users.py --minutes "$minutes" >/dev/null
      echo "запущен $name, 172.31.250.$((100 + i))"
    done
    if [[ "$minutes" == "0" ]]; then echo "работают до остановки: $0 stop"; else echo "работают $minutes мин"; fi
    ;;
  status)
    docker ps --filter "name=$prefix" --format '{{.Names}}  {{.Status}}' | sort -V
    ;;
  stop)
    ids="$(docker ps -q --filter "name=$prefix")"
    if [[ -n "$ids" ]]; then docker stop $ids >/dev/null; echo "остановлено"; else echo "не запущены"; fi
    ;;
  *)
    echo "использование: $0 start [пользователей] [минут] | status | stop" >&2; exit 1
    ;;
esac
