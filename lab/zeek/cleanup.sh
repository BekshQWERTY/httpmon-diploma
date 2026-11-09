#!/bin/sh
# Вызывается Zeek после ротации журнала: $1 — переименованный файл, $2 — имя журнала (http, conn…).
# Системе нужен только http.log. Его ротированные копии хранятся 48 часов: этого хватает,
# чтобы загрузчик дочитал их после перезапуска или сбоя, а диск не заполнялся.
cd /zeek-logs || exit 0
[ "$2" = "http" ] || rm -f -- "$1"
find /zeek-logs -maxdepth 1 -type f -name 'http.*.log' -mmin +2880 -delete
find /zeek-logs -maxdepth 1 -type f ! -name 'http*.log' -name '*.log' -mmin +60 -delete
exit 0
