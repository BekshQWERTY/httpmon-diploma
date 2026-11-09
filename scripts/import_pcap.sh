#!/usr/bin/env bash
# Офлайн-режим: прогоняет запись трафика (.pcap) через Zeek и загружает http.log в БД.
# Повторный запуск с тем же файлом заменяет ранее загруженные события этой записи.
#
#   scripts/import_pcap.sh путь/к/записи.pcap
set -euo pipefail

if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "использование: $0 файл.pcap" >&2
  exit 1
fi

pcap="$(realpath "$1")"
cd "$(dirname "$0")/.."
name="$(basename "${pcap%.*}")"
out="$(pwd)/data/offline/$name"
mkdir -p "$out"
rm -f "$out"/*.log

echo "→ Zeek обрабатывает $pcap"
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$pcap:/input.pcap:ro" -v "$out:/out" -w /out \
  "zeek/zeek:${ZEEK_VERSION:-9.0.1}" zeek -C -r /input.pcap LogAscii::use_json=T

if [[ ! -f "$out/http.log" ]]; then
  echo "в записи нет HTTP-трафика: $out/http.log не создан"
  exit 0
fi

echo "→ загрузка $(wc -l < "$out/http.log") записей в БД (источник pcap:$name)"
docker compose run --rm -v "$out:/offline:ro" ingest \
  python -m app.ingest --file /offline/http.log --sensor "pcap:$name" --replace
