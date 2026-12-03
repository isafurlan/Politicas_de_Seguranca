#!/bin/sh
# Modulo 4 - sobe somente os servicos do Modulo 4 e executa os testes.
# Nao inicia nem altera os servicos dos Modulos 1, 2 e 3.
#
# Uso: ./Scripts/modulo4.sh          (sobe e testa)
#      ./Scripts/modulo4.sh parar    (para os servicos do Modulo 4)
set -e

export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
SERVICOS="firewall-m4 servidor-m4 cliente-m4 admin-m4"

if [ "$1" = "parar" ]; then
  docker compose stop $SERVICOS
  exit 0
fi

mkdir -p Capturas/Modulo4

echo "== 1/2 Subindo: $SERVICOS"
docker compose up -d --build --no-deps $SERVICOS

# Aguarda o servidor responder por HTTPS atraves do firewall (ate ~30 s).
n=0
until docker compose exec -T cliente-m4 curl -sk --max-time 2 -o /dev/null https://10.40.2.10/ 2>/dev/null; do
  n=$((n + 1))
  if [ "$n" -ge 15 ]; then
    echo "ERRO: o servidor nao respondeu atraves do firewall. Veja: docker compose logs firewall-m4 servidor-m4" >&2
    exit 1
  fi
  sleep 2
done

echo "== 2/2 Testes"
sh Scripts/testes_modulo4.sh
