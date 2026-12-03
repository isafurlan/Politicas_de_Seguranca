#!/bin/sh
# Modulo 4 - inicializacao do firewall: aplica a politica e inicia o registro de bloqueios.
set -e

sysctl -q net.ipv4.ip_forward | grep -q '= 1' || {
  echo "ERRO: net.ipv4.ip_forward desligado (veja sysctls no docker-compose.yml)" >&2
  exit 1
}

mkdir -p /capturas
nft -f /etc/firewall/regras.nft
echo "Politica do Modulo 4 aplicada:"
nft list table inet modulo4

# ulogd2 em primeiro plano: se ele parar, o conteiner para e o problema fica visivel.
exec ulogd -c /etc/firewall/ulogd.conf
