#!/bin/sh
# Modulo 3: certificado autoassinado proprio do Nginx "web-m3" (ambiente de laboratorio).
# Independente do certificado dos Modulos 1 e 2.
set -e

# Git Bash (Windows): impede que o -subj "/C=BR/..." seja convertido em caminho do
# Windows, sem afetar a conversao dos caminhos de arquivo. Sem efeito no Linux.
export MSYS2_ARG_CONV_EXCL="/C="

DIR="$(cd "$(dirname "$0")/.." && pwd)/Servidor/certs_m3"
mkdir -p "$DIR"

if [ -f "$DIR/server.crt" ] && [ -f "$DIR/server.key" ]; then
  echo "Certificado do Modulo 3 ja existe em $DIR (apague-o para gerar outro)"
  exit 0
fi

openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout "$DIR/server.key" \
  -out "$DIR/server.crt" \
  -subj "/C=BR/ST=DF/L=Brasilia/O=CIC0201-Lab/CN=web-m3" \
  -addext "subjectAltName=DNS:web-m3,DNS:localhost,IP:127.0.0.1" 2>/dev/null

echo "Certificado do Modulo 3 gerado em $DIR"
