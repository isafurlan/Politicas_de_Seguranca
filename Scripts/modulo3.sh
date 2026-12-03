#!/bin/sh
# Modulo 3 - sobe somente os servicos do Modulo 3 e executa os testes.
# Nao inicia os servicos dos Modulos 1 e 2 (app, web, monitor, monitor_tls),
# entao as capturas deles nao sao sobrescritas.
#
# Uso: ./Scripts/modulo3.sh          (prepara, sobe e testa)
#      ./Scripts/modulo3.sh parar    (para os servicos do Modulo 3)
set -e

cd "$(dirname "$0")/.."
SERVICOS="auth web-m3 cliente"

if [ "$1" = "parar" ]; then
  docker compose stop $SERVICOS
  exit 0
fi

echo "== 1/4 Chave HMAC"
sh Scripts/gerar_chave_hmac.sh

echo "== 2/4 Certificado TLS do Modulo 3"
sh Scripts/gerar_certificado_m3.sh

echo "== 3/4 Subindo: $SERVICOS"
docker compose up -d --build --no-deps $SERVICOS

# Aguarda o auth e o Nginx responderem (ate ~30 s).
n=0
until docker compose exec -T cliente curl -sk -o /dev/null https://web-m3:4443/area-protegida 2>/dev/null; do
  n=$((n + 1))
  if [ "$n" -ge 15 ]; then
    echo "ERRO: https://web-m3:4443 nao respondeu. Veja: docker compose logs auth web-m3" >&2
    exit 1
  fi
  sleep 2
done

echo "== 4/4 Testes"
sh Scripts/testes_modulo3.sh
