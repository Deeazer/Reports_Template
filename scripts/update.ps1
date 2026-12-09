# Обновление развёрнутого приложения на Windows.
# Запускать из каталога репозитория: powershell -ExecutionPolicy Bypass -File scripts\update.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

if (git status --porcelain) {
  Write-Error "В рабочем каталоге есть незакоммиченные изменения. Сохраните или отмените их перед обновлением."
}

git pull --ff-only
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

docker compose up -d --build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

docker compose ps
Write-Host ""
Write-Host "Готово. Схема базы обновляется при старте backend."
Write-Host "Ход миграций: docker compose logs -f backend"
