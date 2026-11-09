FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM caddy:2-alpine
# Снимаем файловую capability с бинарника: контейнер работает от nobody без каких-либо привилегий
# (порт 80 внутри контейнера доступен и так), а с ней запуск при cap_drop: ALL запрещён ядром.
RUN apk add --no-cache libcap && setcap -r /usr/bin/caddy && apk del libcap
COPY Caddyfile /etc/caddy/Caddyfile
COPY --from=build /app/dist /srv
