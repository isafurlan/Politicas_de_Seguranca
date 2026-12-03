#!/bin/sh
# Gera a chave secreta do HMAC (Modulo 3) no arquivo .env lido pelo Docker Compose.
set -e

ENV="$(cd "$(dirname "$0")/.." && pwd)/.env"

if grep -q '^HMAC_KEY=' "$ENV" 2>/dev/null; then
  echo "HMAC_KEY ja existe em $ENV (apague a linha para gerar outra)"
  exit 0
fi

echo "HMAC_KEY=$(openssl rand -hex 32)" >> "$ENV"
echo "Chave HMAC gerada em $ENV"
