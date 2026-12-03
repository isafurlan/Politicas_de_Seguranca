# Modulo 4: servidor da rede de servidores.
# - Nginx com HTTP (80) e HTTPS (443); o certificado de laboratorio e gerado no build.
# - Servicos simulados (socat) de SSH (22) e banco de dados (3306), apenas para
#   demonstrar que estao ativos no servidor e que quem os bloqueia e o firewall.
FROM nginx:1.31.9-alpine

RUN apk add --no-cache openssl socat iproute2 \
 && mkdir -p /etc/nginx/certs \
 && openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
      -keyout /etc/nginx/certs/server.key -out /etc/nginx/certs/server.crt \
      -subj "/C=BR/ST=DF/L=Brasilia/O=CIC0201-Lab/CN=servidor-m4" \
      -addext "subjectAltName=DNS:servidor-m4,IP:10.40.2.10" 2>/dev/null

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY entrypoint.sh /entrypoint-m4.sh
RUN chmod +x /entrypoint-m4.sh

ENTRYPOINT ["/entrypoint-m4.sh"]
