#!/usr/bin/env bash
# Обновление развёрнутого приложения: новая версия из git и пересборка контейнеров.
# Запускать из каталога репозитория: bash scripts/update.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
  echo "В рабочем каталоге есть незакоммиченные изменения." >&2
  echo "Сохраните или отмените их перед обновлением." >&2
  exit 1
fi

git pull --ff-only
docker compose up -d --build
docker compose ps

echo
echo "Готово. Схема базы обновляется при старте backend."
echo "Ход миграций: docker compose logs -f backend"
