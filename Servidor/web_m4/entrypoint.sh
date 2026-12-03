#!/bin/sh
# Modulo 4 - inicializacao do servidor.
set -e

# A rede de clientes so e alcancada atraves do firewall.
ip route replace 10.40.1.0/24 via 10.40.2.2

# Servicos simulados: respondem com um banner e encerram a conexao.
socat TCP-LISTEN:22,fork,reuseaddr SYSTEM:'echo SSH-2.0-OpenSSH_9.9 - servico simulado do Modulo 4' &
socat TCP-LISTEN:3306,fork,reuseaddr SYSTEM:'echo MySQL 8.0 - servico simulado do Modulo 4' &

exec nginx -g 'daemon off;'
