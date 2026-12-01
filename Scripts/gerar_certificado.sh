#!/bin/sh
# Gera certificado autoassinado para o Nginx usar em TLS (ambiente de laboratorio).
set -e

DIR="$(cd "$(dirname "$0")/.." && pwd)/Servidor/certs"
mkdir -p "$DIR"

openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout "$DIR/server.key" \
  -out "$DIR/server.crt" \
  -subj "/C=BR/ST=DF/L=Brasilia/O=CIC0201-Lab/CN=web" \
  -addext "subjectAltName=DNS:web,DNS:localhost,IP:127.0.0.1"

echo "Certificado gerado em $DIR"
